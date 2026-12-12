package dev.agilefreaks.keycloak.saml;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.dom.saml.v2.assertion.AttributeStatementType;
import org.keycloak.dom.saml.v2.assertion.AttributeType;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class DatabaseFederationSAMLAttributeMapperTest {

    private DatabaseFederationSAMLAttributeMapper mapper;

    @BeforeEach
    void setUp() {
        mapper = new DatabaseFederationSAMLAttributeMapper();
    }

    @Test
    void providerIdIsCorrect() {
        assertEquals("db-federation-saml-attribute-mapper", mapper.getId());
    }

    @Test
    void displayCategoryIsAttributeStatement() {
        assertNotNull(mapper.getDisplayCategory());
    }

    @Test
    void displayTypeIsSet() {
        assertEquals("Federated Database Attribute Mapper", mapper.getDisplayType());
    }

    @Test
    void helpTextIsSet() {
        assertNotNull(mapper.getHelpText());
        assertFalse(mapper.getHelpText().isEmpty());
    }

    @Test
    void configPropertiesContainExpectedFields() {
        var props = mapper.getConfigProperties();
        var names = props.stream().map(p -> p.getName()).toList();

        assertTrue(names.contains(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_URL));
        assertTrue(names.contains(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_USER));
        assertTrue(names.contains(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_PASSWORD));
        assertTrue(names.contains(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_QUERY));
        assertTrue(names.contains(DatabaseFederationSAMLAttributeMapper.CONFIG_USER_ID_ATTRIBUTE));
    }

    @Test
    void configPropertiesHaveDefaults() {
        var props = mapper.getConfigProperties();
        var dbUrlProp = props.stream()
                .filter(p -> p.getName().equals(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_URL))
                .findFirst().orElseThrow();
        assertEquals("", dbUrlProp.getDefaultValue());

        var userIdProp = props.stream()
                .filter(p -> p.getName().equals(DatabaseFederationSAMLAttributeMapper.CONFIG_USER_ID_ATTRIBUTE))
                .findFirst().orElseThrow();
        assertEquals("external_id", userIdProp.getDefaultValue());
    }

    @Nested
    class TransformAttributeStatement {

        // session and clientSession are not used by the mapper, pass null
        @Test
        void skipsWhenNoQueryConfigured() {
            ProtocolMapperModel mappingModel = new ProtocolMapperModel();
            mappingModel.setConfig(Map.of());

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mappingModel, null, null, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }

        @Test
        void skipsWhenQueryIsBlank() {
            ProtocolMapperModel mappingModel = new ProtocolMapperModel();
            mappingModel.setConfig(Map.of(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_QUERY, "   "));

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mappingModel, null, null, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }

        @Test
        void skipsWhenUserHasNoIdAttribute() {
            UserModel user = mock(UserModel.class);
            when(user.getFirstAttribute("external_id")).thenReturn(null);
            when(user.getUsername()).thenReturn("testuser");

            UserSessionModel userSession = mock(UserSessionModel.class);
            when(userSession.getUser()).thenReturn(user);

            ProtocolMapperModel mappingModel = new ProtocolMapperModel();
            Map<String, String> config = new HashMap<>();
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_QUERY, "SELECT name FROM orgs WHERE id = ?");
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_USER_ID_ATTRIBUTE, "external_id");
            mappingModel.setConfig(config);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mappingModel, null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }

        @Test
        void skipsWhenDbConnectionFails() {
            UserModel user = mock(UserModel.class);
            when(user.getFirstAttribute("external_id")).thenReturn("12345");
            when(user.getUsername()).thenReturn("testuser");

            UserSessionModel userSession = mock(UserSessionModel.class);
            when(userSession.getUser()).thenReturn(user);

            ProtocolMapperModel mappingModel = new ProtocolMapperModel();
            Map<String, String> config = new HashMap<>();
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_QUERY, "SELECT name FROM orgs WHERE id = ?");
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_USER_ID_ATTRIBUTE, "external_id");
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_URL, "jdbc:postgresql://nonexistent:5432/db");
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_USER, "nobody");
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_PASSWORD, "nothing");
            mappingModel.setConfig(config);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            // Should not throw — errors are caught and logged
            mapper.transformAttributeStatement(attributeStatement, mappingModel, null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }
    }

    @Nested
    class DatabaseConnection {

        private static final String FEDERATION_ID = "federation-component-id";
        private static final String QUERY = "SELECT name AS \"CompanyName\" FROM orgs WHERE id = ?";

        @Test
        void usesFederationConnectionWhenMapperHasNone() throws SQLException {
            String url = "jdbc:h2:mem:federation_connection;DB_CLOSE_DELAY=-1";
            createOrg(url, "federation_user", "federation-password", "From Federation");
            RealmModel realm = realmWith(federation(url, "federation_user", "federation-password"));
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mapperWithoutConnection(), null, userSession, null);

            assertEquals(List.of("From Federation"), companyNames(attributeStatement));
        }

        @Test
        void usesFederationLinkWhenUserIdNamesNoFederation() throws SQLException {
            String url = "jdbc:h2:mem:federation_link_connection;DB_CLOSE_DELAY=-1";
            createOrg(url, "federation_user", "federation-password", "From Federation");
            RealmModel realm = realmWith(federation(url, "federation_user", "federation-password"));
            UserModel user = user("local-user-id");
            when(user.getFederationLink()).thenReturn(FEDERATION_ID);
            UserSessionModel userSession = userSession(user, realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mapperWithoutConnection(), null, userSession, null);

            assertEquals(List.of("From Federation"), companyNames(attributeStatement));
        }

        @Test
        void usesFederationConnectionWhenMapperUrlIsBlank() throws SQLException {
            String url = "jdbc:h2:mem:blank_mapper_url;DB_CLOSE_DELAY=-1";
            createOrg(url, "federation_user", "federation-password", "From Federation");
            RealmModel realm = realmWith(federation(url, "federation_user", "federation-password"));
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement,
                    mapperWithConnection("   ", "", ""), null, userSession, null);

            assertEquals(List.of("From Federation"), companyNames(attributeStatement));
        }

        @Test
        void usesMapperConnectionWhenSet() throws SQLException {
            String mapperUrl = "jdbc:h2:mem:mapper_connection;DB_CLOSE_DELAY=-1";
            createOrg(mapperUrl, "mapper_user", "mapper-password", "From Mapper");
            String federationUrl = "jdbc:h2:mem:ignored_federation_connection;DB_CLOSE_DELAY=-1";
            createOrg(federationUrl, "federation_user", "federation-password", "From Federation");
            RealmModel realm = realmWith(federation(federationUrl, "federation_user", "federation-password"));
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement,
                    mapperWithConnection(mapperUrl, "mapper_user", "mapper-password"), null, userSession, null);

            assertEquals(List.of("From Mapper"), companyNames(attributeStatement));
            verifyNoInteractions(realm);
        }

        @Test
        void doesNotCompleteMapperConnectionFromFederation() throws SQLException {
            String url = "jdbc:h2:mem:partial_mapper_connection;DB_CLOSE_DELAY=-1";
            createOrg(url, "federation_user", "federation-password", "From Federation");
            RealmModel realm = realmWith(federation(url, "federation_user", "federation-password"));
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            // Should not throw — the mapper's own URL is used without credentials, and the failure is caught and logged
            mapper.transformAttributeStatement(attributeStatement,
                    mapperWithConnection(url, "", ""), null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
            verifyNoInteractions(realm);
        }

        @Test
        void skipsWhenMapperHasNoConnectionAndUserIsNotFederated() {
            RealmModel realm = mock(RealmModel.class);
            UserSessionModel userSession = userSession(user("local-user-id"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mapperWithoutConnection(), null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
            verifyNoInteractions(realm);
        }

        @Test
        void skipsWhenFederationComponentIsMissing() {
            RealmModel realm = mock(RealmModel.class);
            when(realm.getComponent(FEDERATION_ID)).thenReturn(null);
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realm);

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mapperWithoutConnection(), null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }

        @Test
        void skipsWhenFederationHasNoUrl() {
            ComponentModel federation = federation("jdbc:h2:mem:unused", "federation_user", "federation-password");
            federation.getConfig().remove("url");
            UserSessionModel userSession = userSession(user("f:" + FEDERATION_ID + ":12345"), realmWith(federation));

            AttributeStatementType attributeStatement = new AttributeStatementType();

            mapper.transformAttributeStatement(attributeStatement, mapperWithoutConnection(), null, userSession, null);

            assertTrue(attributeStatement.getAttributes().isEmpty());
        }

        // The first connection to an H2 in-memory database creates it, owned by that user and password
        private void createOrg(String url, String dbUser, String dbPassword, String name) throws SQLException {
            try (Connection conn = DriverManager.getConnection(url, dbUser, dbPassword);
                Statement stmt = conn.createStatement()) {
                stmt.execute("CREATE TABLE orgs (id VARCHAR(20), name VARCHAR(50))");
                stmt.execute("INSERT INTO orgs VALUES ('12345', '" + name + "')");
            }
        }

        private ComponentModel federation(String url, String dbUser, String dbPassword) {
            ComponentModel federation = new ComponentModel();
            federation.setId(FEDERATION_ID);
            federation.put("url", url);
            federation.put("user", dbUser);
            federation.put("password", dbPassword);
            return federation;
        }

        private RealmModel realmWith(ComponentModel federation) {
            RealmModel realm = mock(RealmModel.class);
            when(realm.getComponent(FEDERATION_ID)).thenReturn(federation);
            return realm;
        }

        private UserModel user(String id) {
            UserModel user = mock(UserModel.class);
            when(user.getId()).thenReturn(id);
            when(user.getFirstAttribute("external_id")).thenReturn("12345");
            when(user.getUsername()).thenReturn("testuser");
            return user;
        }

        private UserSessionModel userSession(UserModel user, RealmModel realm) {
            UserSessionModel userSession = mock(UserSessionModel.class);
            when(userSession.getUser()).thenReturn(user);
            when(userSession.getRealm()).thenReturn(realm);
            return userSession;
        }

        private ProtocolMapperModel mapperWithoutConnection() {
            ProtocolMapperModel mappingModel = new ProtocolMapperModel();
            Map<String, String> config = new HashMap<>();
            config.put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_QUERY, QUERY);
            mappingModel.setConfig(config);
            return mappingModel;
        }

        private ProtocolMapperModel mapperWithConnection(String url, String dbUser, String dbPassword) {
            ProtocolMapperModel mappingModel = mapperWithoutConnection();
            mappingModel.getConfig().put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_URL, url);
            mappingModel.getConfig().put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_USER, dbUser);
            mappingModel.getConfig().put(DatabaseFederationSAMLAttributeMapper.CONFIG_DB_PASSWORD, dbPassword);
            return mappingModel;
        }

        private List<Object> companyNames(AttributeStatementType attributeStatement) {
            return attributeStatement.getAttributes().stream()
                    .map(AttributeStatementType.ASTChoiceType::getAttribute)
                    .filter(attribute -> attribute.getName().equals("CompanyName"))
                    .flatMap(attribute -> attribute.getAttributeValue().stream())
                    .toList();
        }
    }

    @Nested
    class SamlAttributeType {

        @Test
        void attributeTypeHasCorrectNameFormat() {
            AttributeType attr = new AttributeType("TestAttr");
            attr.setNameFormat("urn:oasis:names:tc:SAML:2.0:attrname-format:uri");
            attr.setFriendlyName("TestAttr");
            attr.addAttributeValue("testValue");

            assertEquals("TestAttr", attr.getName());
            assertEquals("TestAttr", attr.getFriendlyName());
            assertEquals("urn:oasis:names:tc:SAML:2.0:attrname-format:uri", attr.getNameFormat());
            assertEquals(1, attr.getAttributeValue().size());
            assertEquals("testValue", attr.getAttributeValue().get(0));
        }

        @Test
        void attributeTypeWithNoValueHasEmptyList() {
            AttributeType attr = new AttributeType("EmptyAttr");
            attr.setFriendlyName("EmptyAttr");
            attr.setNameFormat("urn:oasis:names:tc:SAML:2.0:attrname-format:uri");

            assertEquals(0, attr.getAttributeValue().size());
        }

        @Test
        void attributeStatementAcceptsMultipleAttributes() {
            AttributeStatementType statement = new AttributeStatementType();

            AttributeType attr1 = new AttributeType("Attr1");
            attr1.addAttributeValue("val1");
            statement.addAttribute(new AttributeStatementType.ASTChoiceType(attr1));

            AttributeType attr2 = new AttributeType("Attr2");
            attr2.addAttributeValue("val2");
            statement.addAttribute(new AttributeStatementType.ASTChoiceType(attr2));

            assertEquals(2, statement.getAttributes().size());
        }
    }
}
