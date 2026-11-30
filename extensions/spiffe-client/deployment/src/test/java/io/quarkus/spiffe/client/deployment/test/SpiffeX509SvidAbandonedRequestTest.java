package io.quarkus.spiffe.client.deployment.test;

import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.DEFAULT_SPIFFE_ID;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.MAX_CONCURRENT_STREAMS;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.MODE_PATH;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.STALLED_REQUESTS_PATH;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.inject.Inject;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.test.common.QuarkusTestResource;
import io.smallrye.mutiny.subscription.Cancellable;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpMethod;

/**
 * A connection to the Workload API serves a limited number of requests at the same time. A request that the client gives
 * up must give its stream back. Otherwise, the client runs out of streams and cannot reach the Workload API anymore.
 */
@QuarkusTestResource(SpiffeX509TestResource.class)
class SpiffeX509SvidAbandonedRequestTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @RegisterExtension
    static final QuarkusExtensionTest CONFIG = new QuarkusExtensionTest()
            .overrideRuntimeConfigKey("quarkus.spiffe-client.endpoint-socket", "${x509.quarkus.spiffe-client.endpoint-socket}")
            .overrideRuntimeConfigKey("quarkus.spiffe-client.request-timeout", "2s");

    @Inject
    X509SvidClient x509SvidClient;

    @Inject
    Vertx vertx;

    @ConfigProperty(name = "spiffe.x509.test.admin-url")
    String adminUrl;

    private final List<Cancellable> subscriptions = new ArrayList<>();

    @AfterEach
    void healthyWorkloadApiAgain() throws Exception {
        // a failed test must not leave requests behind that other tests would count
        subscriptions.forEach(Cancellable::cancel);
        admin(HttpMethod.POST, MODE_PATH, "HEALTHY");
        await().atMost(TIMEOUT).until(() -> stalledRequests() == 0);
    }

    @Test
    void requestOfASubscriberThatIsGoneGivesItsStreamBack() {
        for (Cancellable subscription : subscribe(MAX_CONCURRENT_STREAMS + 50, new AtomicInteger())) {
            // the client does not have the gRPC request yet
            subscription.cancel();
        }
        assertThat(x509SvidClient.getWorkloadCertificate().await().atMost(TIMEOUT).subject()).isEqualTo(DEFAULT_SPIFFE_ID);
    }

    @Test
    void requestThatArrivesAfterItsTimeoutGivesItsStreamBack() throws Exception {
        // the Workload API accepts the requests and never answers them
        admin(HttpMethod.POST, MODE_PATH, "STALLED");
        // these requests take every stream of the connection
        List<Cancellable> stalled = subscribe(MAX_CONCURRENT_STREAMS, new AtomicInteger());
        await().atMost(TIMEOUT).until(() -> stalledRequests() == MAX_CONCURRENT_STREAMS);
        // these wait for a stream until their request timeout is over
        AtomicInteger timedOut = new AtomicInteger();
        subscribe(50, timedOut);
        await().atMost(TIMEOUT).until(() -> timedOut.get() == 50);
        // the streams are free now, and the client gets the 50 requests that nobody waits for anymore
        stalled.forEach(Cancellable::cancel);
        // every stream must be available again
        subscribe(MAX_CONCURRENT_STREAMS, new AtomicInteger());
        await().atMost(TIMEOUT).until(() -> stalledRequests() == MAX_CONCURRENT_STREAMS);
    }

    private List<Cancellable> subscribe(int count, AtomicInteger failures) {
        List<Cancellable> subscribed = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            subscribed.add(x509SvidClient.getWorkloadCertificate().subscribe().with(x509Svid -> {
            }, failure -> failures.incrementAndGet()));
        }
        subscriptions.addAll(subscribed);
        return subscribed;
    }

    private int stalledRequests() throws Exception {
        return Integer.parseInt(admin(HttpMethod.GET, STALLED_REQUESTS_PATH, null));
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
