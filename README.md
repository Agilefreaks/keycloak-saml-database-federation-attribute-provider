# keycloak-saml-database-federation-attribute-provider

### Compatible with Keycloak 26.4.

Keycloak SAML protocol mapper that fetches user attributes from an external JDBC database at assertion build time. Column names from the SQL query result become SAML attribute names.

## Build

```bash
mvn clean package
```

## Add to Keycloak

### Dockerfile

Add the .jar package before building Keycloak.

```Dockerfile
# ...
ADD --chown=keycloak:keycloak --chmod=644 \
    https://github.com/Agilefreaks/keycloak-saml-database-federation-attribute-provider/releases/download/v0.1.0/keycloak-saml-database-federation-attribute-provider-with-dependencies.jar \
    /opt/keycloak/providers/
# ...
```

### Local

1. Copy `keycloak-saml-database-federation-attribute-provider-with-dependencies.jar` to /providers.
2. Build and start keycloak:

```bash
./bin/kc.sh start-dev
```

## Configuration

Add the **Database Attribute Mapper** protocol mapper to a SAML client with:

| Property | Description |
|----------|-------------|
| Database URL | JDBC connection URL. Leave blank to reuse the federation's connection (see below). |
| Database User | Database username. Only used when Database URL is set. |
| Database Password | Database password. Only used when Database URL is set. |
| SQL Query | Query with `?` placeholder for user ID. Column aliases become attribute names. |
| User ID Attribute | Keycloak user attribute containing the external user ID (default: `external_id`) |

### Reusing the federation's connection

Leave Database URL, Database User and Database Password blank to run the query on the connection of the user's database federation: the mapper then reads `url`, `user` and `password` from the user storage component the user comes from (the configuration of the `singular-db-user-provider` federation), and the query runs as that database user. Users that do not come from such a component get no attributes.

This is the recommended setup. Keycloak does not mask protocol mapper configuration, so a password stored on the mapper is returned by the admin REST API and by realm exports.
