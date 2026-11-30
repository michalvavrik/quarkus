package io.quarkus.spiffe.client.deployment.test;

import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.DEFAULT_SPIFFE_ID;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.MODE_PATH;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.STALLED_REQUESTS_PATH;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.X509_SVID_REUSE_PATH;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.X509_SVID_TTL_PATH;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

import java.net.URI;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.runtime.StartupEvent;
import io.quarkus.spiffe.client.SpiffeAuthorizationException;
import io.quarkus.spiffe.client.SpiffeClient;
import io.quarkus.spiffe.svid.x509.WorkloadCertificateDocument;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.test.common.QuarkusTestResource;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpMethod;

@QuarkusTestResource(SpiffeX509TestResource.class)
class SpiffeX509SvidCachingClientTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final String LOG_CATEGORY = "io.quarkus.spiffe.client.runtime.internal.X509SvidCachingClientImpl";

    @RegisterExtension
    static final QuarkusExtensionTest CONFIG = new QuarkusExtensionTest()
            .withApplicationRoot(root -> root.addClass(StartupObserver.class))
            .overrideRuntimeConfigKey("quarkus.spiffe-client.endpoint-socket", "${x509.quarkus.spiffe-client.endpoint-socket}")
            .overrideRuntimeConfigKey("quarkus.spiffe-client.x509-svid.refresh-interval", "1s")
            .overrideRuntimeConfigKey("quarkus.spiffe-client.request-timeout", "2s");

    @ApplicationScoped
    static class StartupObserver {

        private volatile WorkloadCertificateDocument x509SvidAtStartup;

        void onStart(@Observes StartupEvent event, X509SvidCachingClient x509SvidCachingClient) {
            x509SvidAtStartup = x509SvidCachingClient.getCurrentWorkloadCertificate();
        }

        // a method, because the test gets a client proxy of this bean and a proxy does not have the state of the bean
        WorkloadCertificateDocument x509SvidAtStartup() {
            return x509SvidAtStartup;
        }
    }

    @Inject
    StartupObserver startupObserver;

    @Inject
    X509SvidCachingClient x509SvidCachingClient;

    @Inject
    X509SvidClient x509SvidClient;

    @Inject
    SpiffeClient spiffeClient;

    @Inject
    Vertx vertx;

    @ConfigProperty(name = "spiffe.x509.test.admin-url")
    String adminUrl;

    // each test asserts the messages it causes, so a test also passes when it runs alone
    private final List<String> logMessages = new CopyOnWriteArrayList<>();
    private final Handler logHandler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            logMessages.add(record.getMessage());
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };

    @BeforeEach
    void captureLog() {
        Logger.getLogger(LOG_CATEGORY).addHandler(logHandler);
    }

    @AfterEach
    void healthyWorkloadApiAgain() throws Exception {
        admin(X509_SVID_TTL_PATH, "P1D");
        admin(X509_SVID_REUSE_PATH, "false");
        admin(MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).untilAsserted(() -> assertThat(lifetime(currentX509Svid())).isGreaterThan(TIMEOUT));
        Logger.getLogger(LOG_CATEGORY).removeHandler(logHandler);
    }

    @Test
    void x509SvidIsAvailableWhenTheApplicationStarts() {
        assertThat(startupObserver.x509SvidAtStartup()).isNotNull();
        assertThat(startupObserver.x509SvidAtStartup().subject()).isEqualTo(DEFAULT_SPIFFE_ID);
        assertThat(x509SvidCachingClient.getCurrentWorkloadCertificate().subject()).isEqualTo(DEFAULT_SPIFFE_ID);
    }

    @Test
    void x509SvidClientStaysTheNonCachingClient() {
        assertThat(x509SvidClient).isSameAs(spiffeClient);
        assertThat(x509SvidClient).isNotInstanceOf(X509SvidCachingClient.class);
        assertThat(x509SvidCachingClient).isNotSameAs(x509SvidClient);
    }

    @Test
    void rotatedX509SvidIsPickedUp() {
        // the fake Workload API issues a new leaf certificate on every request
        WorkloadCertificateDocument first = x509SvidCachingClient.getCurrentWorkloadCertificate();
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() != first);
        assertThat(leaf(x509SvidCachingClient.getCurrentWorkloadCertificate())).isNotEqualTo(leaf(first));
    }

    @Test
    void unchangedX509SvidIsKept() throws Exception {
        admin(X509_SVID_REUSE_PATH, "true");
        // two refresh intervals later the reused X.509-SVID is the current one, and the next periods keep its instance
        await().pollDelay(Duration.ofMillis(2500)).atMost(TIMEOUT).until(() -> true);
        WorkloadCertificateDocument reused = x509SvidCachingClient.getCurrentWorkloadCertificate();
        await().during(Duration.ofMillis(2500)).atMost(TIMEOUT)
                .until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() == reused);
    }

    @Test
    void getWorkloadCertificateReturnsTheCurrentX509Svid() throws Exception {
        // without rotation both methods must return the same instance
        admin(X509_SVID_REUSE_PATH, "true");
        await().pollDelay(Duration.ofMillis(2500)).atMost(TIMEOUT).until(() -> true);
        assertThat(x509SvidCachingClient.getWorkloadCertificate().await().atMost(TIMEOUT))
                .isSameAs(x509SvidCachingClient.getCurrentWorkloadCertificate());
    }

    @Test
    void deniedWorkloadLosesItsX509SvidUntilItIsIssuedAgain() throws Exception {
        assertThat(x509SvidCachingClient.getCurrentWorkloadCertificate()).isNotNull();
        admin(MODE_PATH, "PERMISSION_DENIED");
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() == null);
        assertThatThrownBy(() -> x509SvidCachingClient.getWorkloadCertificate().await().atMost(TIMEOUT))
                .hasCauseInstanceOf(SpiffeAuthorizationException.class);
        admin(MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() != null);
        assertThat(logMessages).anyMatch(m -> m.contains("no longer issues"));
        assertThat(logMessages).anyMatch(m -> m.contains("works again"));
    }

    @Test
    void x509SvidIsKeptWhileTheWorkloadApiIsDown() throws Exception {
        admin(MODE_PATH, "GRPC_DOWN");
        // the requests that were already on their way are over after two refresh intervals
        await().pollDelay(Duration.ofMillis(2500)).atMost(TIMEOUT).until(() -> true);
        WorkloadCertificateDocument current = x509SvidCachingClient.getCurrentWorkloadCertificate();
        assertThat(current).isNotNull();
        await().during(Duration.ofMillis(2500)).atMost(TIMEOUT)
                .until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() == current);
        admin(MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() != current);
        assertThat(logMessages).anyMatch(m -> m.contains("the client keeps fetching"));
        assertThat(logMessages).anyMatch(m -> m.contains("works again"));
    }

    @Test
    void workloadApiThatDoesNotAnswerDoesNotStopTheRefresh() throws Exception {
        // the Workload API accepts the requests and never answers them
        admin(MODE_PATH, "STALLED");
        // the request that was already on its way is over after two refresh intervals
        await().pollDelay(Duration.ofMillis(2500)).atMost(TIMEOUT).until(() -> true);
        WorkloadCertificateDocument current = x509SvidCachingClient.getCurrentWorkloadCertificate();
        assertThat(current).isNotNull();
        // longer than the request timeout, so at least one request timed out
        await().during(Duration.ofSeconds(3)).atMost(TIMEOUT)
                .until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() == current);
        admin(MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() != current);
        // the client cancelled the requests that it gave up, so no stream stays open
        await().atMost(TIMEOUT).until(() -> "0".equals(admin(HttpMethod.GET, STALLED_REQUESTS_PATH, null)));
    }

    @Test
    void expiredX509SvidIsNotHandedOut() throws Exception {
        admin(X509_SVID_TTL_PATH, "PT3S");
        // the next refresh brings an X.509-SVID that is valid for three seconds
        await().atMost(TIMEOUT).untilAsserted(() -> assertThat(lifetime(currentX509Svid()))
                .isLessThanOrEqualTo(Duration.ofSeconds(3)));
        admin(MODE_PATH, "GRPC_DOWN");
        // no new X.509-SVID can be fetched, so the client has none once the current one expired
        await().atMost(TIMEOUT).until(() -> x509SvidCachingClient.getCurrentWorkloadCertificate() == null);
        admin(X509_SVID_TTL_PATH, "P1D");
        admin(MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).untilAsserted(() -> assertThat(lifetime(currentX509Svid())).isGreaterThan(TIMEOUT));
        // the refresh interval of one second is more than a quarter of three seconds
        assertThat(logMessages).anyMatch(m -> m.contains("exceeds a quarter of the X.509-SVID lifetime"));
        assertThat(logMessages).anyMatch(m -> m.contains("expired at"));
    }

    private WorkloadCertificateDocument currentX509Svid() {
        WorkloadCertificateDocument current = x509SvidCachingClient.getCurrentWorkloadCertificate();
        assertThat(current).isNotNull();
        return current;
    }

    private static X509Certificate leaf(WorkloadCertificateDocument document) {
        return document.certificateChain().chain().getFirst();
    }

    private static Duration lifetime(WorkloadCertificateDocument document) {
        X509Certificate leaf = leaf(document);
        return Duration.between(leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant());
    }

    private void admin(String path, String body) throws Exception {
        admin(HttpMethod.POST, path, body);
    }

    private String admin(HttpMethod method, String path, String body) throws Exception {
        URI uri = URI.create(adminUrl);
        HttpClient client = vertx.createHttpClient();
        try {
            return client.request(method, uri.getPort(), uri.getHost(), path)
                    .compose(request -> body == null ? request.send() : request.send(Buffer.buffer(body)))
                    .compose(response -> {
                        assertThat(response.statusCode()).isEqualTo(200);
                        return response.body();
                    })
                    .await(TIMEOUT)
                    .toString();
        } finally {
            client.close().await(TIMEOUT);
        }
    }
}
