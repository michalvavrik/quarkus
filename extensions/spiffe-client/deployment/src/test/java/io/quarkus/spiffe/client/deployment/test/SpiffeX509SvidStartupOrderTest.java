package io.quarkus.spiffe.client.deployment.test;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import jakarta.inject.Inject;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.builder.Version;
import io.quarkus.maven.dependency.Dependency;
import io.quarkus.spiffe.svid.x509.X509Svid;
import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.test.common.QuarkusTestResource;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientResponse;
import io.vertx.core.http.HttpMethod;

/**
 * The OIDC client discovers its provider at startup, in a service that only waits for the TLS registry. The Workload API
 * holds back the first X.509-SVID, so the discovery only works when the TLS registry itself waits for the X.509-SVID.
 */
@QuarkusTestResource(SpiffeX509TestResource.class)
class SpiffeX509SvidStartupOrderTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @RegisterExtension
    static final QuarkusExtensionTest CONFIG = new QuarkusExtensionTest()
            .withApplicationRoot(root -> root.addClass(TlsConfigurations.class))
            .setForcedDependencies(List.of(
                    Dependency.of("io.quarkus", "quarkus-tls-registry-deployment", Version.getVersion()),
                    Dependency.of("io.quarkus", "quarkus-oidc-client-deployment", Version.getVersion())))
            .overrideConfigKey("quarkus.keycloak.devservices.enabled", "false")
            .overrideRuntimeConfigKey("quarkus.spiffe-client.endpoint-socket",
                    "${x509.slow-start.quarkus.spiffe-client.endpoint-socket}")
            .overrideRuntimeConfigKey("quarkus.oidc-client.auth-server-url", "${spiffe.x509.test.oidc-provider-url}")
            .overrideRuntimeConfigKey("quarkus.oidc-client.client-id", "spiffe-workload")
            .overrideRuntimeConfigKey("quarkus.oidc-client.credentials.secret", "secret")
            .overrideRuntimeConfigKey("quarkus.oidc-client.tls.tls-configuration-name", "oidc-provider");

    @X509Svid(tls = "oidc-provider", spiffeId = SpiffeX509TestResource.SECONDARY_SPIFFE_ID)
    static class TlsConfigurations {
    }

    @Inject
    Vertx vertx;

    @ConfigProperty(name = "spiffe.x509.test.admin-url")
    String adminUrl;

    @Test
    void oidcClientDiscoversItsProviderAtStartup() throws Exception {
        // nothing has used the OIDC client yet, so the only request is the discovery at startup; a discovery that
        // fails at startup is repeated when the OIDC client is used for the first time
        assertThat(oidcProviderRequests()).isEqualTo("1");
    }

    private String oidcProviderRequests() throws Exception {
        URI uri = URI.create(adminUrl);
        HttpClient client = vertx.createHttpClient();
        try {
            return client.request(HttpMethod.GET, uri.getPort(), uri.getHost(),
                    SpiffeX509TestResource.OIDC_PROVIDER_REQUESTS_PATH)
                    .compose(request -> request.send())
                    .compose(HttpClientResponse::body)
                    .await(TIMEOUT)
                    .toString();
        } finally {
            client.close().await(TIMEOUT);
        }
    }
}
