package io.quarkus.spiffe.client.runtime.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.quarkus.runtime.configuration.ConfigurationException;
import io.quarkus.spiffe.client.SpiffeAuthorizationException;
import io.quarkus.spiffe.client.SpiffeConnectionException;
import io.quarkus.spiffe.client.runtime.internal.X509SvidCachingClientImpl.Timing;
import io.quarkus.spiffe.svid.x509.WorkloadCertificateChain;
import io.quarkus.spiffe.svid.x509.WorkloadCertificateDocument;
import io.quarkus.spiffe.svid.x509.WorkloadTrustBundle;
import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.smallrye.certs.KeyAlgorithm;
import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.subscription.UniEmitter;
import io.vertx.core.Handler;
import io.vertx.core.Vertx;
import io.vertx.grpc.common.GrpcStatus;

class X509SvidCachingClientImplTest {

    private static final String SPIFFE_ID = "spiffe://test.quarkus.io/workload";
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    // long enough that no periodic fetch happens during a test, the tests that need one call refresh()
    private static final Duration NO_PERIODIC_FETCH = Duration.ofMinutes(5);
    private static final Duration EVERY_100_MILLIS = Duration.ofMillis(100);
    // The start waits a minute for the first document, which is longer than a test waits. So the wait of a test only
    // ends when the client ends it, for example when the first document arrives.
    // A failed fetch is retried after 50, 100 and then every 200 milliseconds. A request has one second to answer.
    private static final Timing FAST = new Timing(Duration.ofMinutes(1), Duration.ofMillis(50), Duration.ofMillis(200),
            Duration.ofSeconds(1));
    // the retry of a failed fetch comes after the test is over
    private static final Timing NO_RETRY = new Timing(Duration.ofMinutes(1), Duration.ofMinutes(1), Duration.ofMinutes(1),
            Duration.ofSeconds(1));
    private static final AtomicLong SERIAL = new AtomicLong();

    private static Vertx vertx;
    private static KeyPair keyPair;
    private static X509Certificate leaf;
    private static X509Certificate rotatedLeaf;
    private static X509Certificate expiredLeaf;

    private final List<X509SvidCachingClientImpl> clients = new ArrayList<>();

    @BeforeAll
    static void certificates() throws Exception {
        vertx = Vertx.vertx();
        keyPair = KeyAlgorithm.EC_P256.generateKeyPair();
        Instant now = Instant.now();
        leaf = certificate(now.minusSeconds(60), now.plus(Duration.ofDays(1)));
        rotatedLeaf = certificate(now.minusSeconds(60), now.plus(Duration.ofDays(2)));
        expiredLeaf = certificate(now.minus(Duration.ofDays(2)), now.minus(Duration.ofDays(1)));
    }

    @AfterAll
    static void closeVertx() throws Exception {
        vertx.close().await(TIMEOUT);
    }

    @AfterEach
    void closeClients() {
        clients.forEach(X509SvidCachingClientImpl::close);
    }

    @Test
    void firstFetchMakesTheDocumentAvailable() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(1);
    }

    @Test
    void failedFirstFetchIsRetriedUntilItSucceeds() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        agent.failuresLeft.set(4);
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(5);
    }

    @Test
    void startWaitsForTheFirstDocument() throws Exception {
        Timing patient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMinutes(1));
        StubAgent agent = new StubAgent(document(leaf));
        agent.holdsLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, patient, NO_PERIODIC_FETCH);
        CompletableFuture<Void> startOfTheApplication = client.awaitFirstFetch();
        await().atMost(TIMEOUT).until(() -> agent.pending.size() == 1);
        assertThat(startOfTheApplication).isNotDone();
        agent.release();
        startOfTheApplication.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
    }

    @Test
    void startStopsWaitingWhenNoDocumentArrivesAndTheClientKeepsFetching() throws Exception {
        Timing shortWait = new Timing(Duration.ofMillis(300), FAST.backoff(), FAST.maxBackoff(), FAST.requestTimeout());
        StubAgent agent = new StubAgent(document(leaf));
        agent.failuresLeft.set(Integer.MAX_VALUE);
        X509SvidCachingClientImpl client = start(agent, shortWait, NO_PERIODIC_FETCH);
        client.awaitFirstFetch().get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        // the application starts although the first fetch is not over
        assertThat(client.firstFetch()).isNotDone();
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
        // the agent recovers after the application started
        agent.failuresLeft.set(0);
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
    }

    @ParameterizedTest
    @EnumSource(value = GrpcStatus.class, names = { "INVALID_ARGUMENT", "UNIMPLEMENTED" })
    void requestThatCannotBeRetriedEndsTheWaitAndTheFetching(GrpcStatus status) throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        agent.failure = SpiffeClientImpl.mapGrpcError(status, null);
        agent.failuresLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, FAST, EVERY_100_MILLIS);
        // the client gives up, so the start does not wait any longer
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
        // and it stops the periodic fetch, which would get the document that the agent has now
        await().during(Duration.ofMillis(500)).atMost(TIMEOUT).until(() -> agent.fetches.get() == 1);
        // nothing requests the document anymore, and a caller gets the failure that ended the fetching
        client.refresh();
        assertThatThrownBy(() -> client.getWorkloadCertificate().await().atMost(TIMEOUT)).hasCause(agent.failure);
        assertThat(agent.fetches).hasValue(1);
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
    }

    @ParameterizedTest
    @EnumSource(value = GrpcStatus.class, names = { "UNAVAILABLE", "INTERNAL", "UNKNOWN", "DEADLINE_EXCEEDED" })
    void otherRejectedRequestsAreRetried(GrpcStatus status) throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        agent.failure = SpiffeClientImpl.mapGrpcError(status, "agent not ready");
        agent.failuresLeft.set(2);
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(3);
    }

    @Test
    void documentIsFetchedPeriodically() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, EVERY_100_MILLIS);
        awaitFirstFetch(client);
        agent.document = document(rotatedLeaf);
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
    }

    @Test
    void failedRefreshKeepsTheDocument() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        WorkloadCertificateDocument document = client.getCurrentWorkloadCertificate();
        agent.failuresLeft.set(Integer.MAX_VALUE);
        client.refresh();
        // the refresh and several of its retries failed
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 5);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(document);
    }

    @Test
    void failedRefreshIsRetriedUntilItSucceeds() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        agent.document = document(rotatedLeaf);
        agent.failuresLeft.set(3);
        client.refresh();
        // there is no periodic fetch in this test, so only the retries can bring the rotated document
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
        assertThat(agent.fetches).hasValue(5);
    }

    @Test
    void refreshIsSkippedWhileAFetchIsPending() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        // the held request must not time out during the test
        Timing patient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMinutes(1));
        X509SvidCachingClientImpl client = start(agent, patient, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        agent.holdsLeft.set(1);
        client.refresh();
        await().atMost(TIMEOUT).until(() -> agent.pending.size() == 1);
        client.refresh();
        client.refresh();
        assertThat(agent.fetches).hasValue(2); // the first fetch and the pending one
        agent.release();
        await().atMost(TIMEOUT).untilAsserted(() -> {
            client.refresh();
            assertThat(agent.fetches.get()).isGreaterThan(2);
        });
    }

    @Test
    void backoffDoublesUpToTheMaximum() {
        Timing timing = new Timing(Duration.ofMinutes(1), Duration.ofSeconds(1), Duration.ofSeconds(30),
                Duration.ofSeconds(10));
        X509SvidCachingClientImpl client = client(new StubAgent(document(leaf)), timing, Duration.ofMinutes(5));
        assertThat(List.of(client.backoff(0), client.backoff(1), client.backoff(2), client.backoff(3), client.backoff(4),
                client.backoff(5), client.backoff(6)))
                .containsExactly(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 30_000L);
        // no overflow after a long outage
        assertThat(client.backoff(62)).isEqualTo(30_000L);
        assertThat(client.backoff(Integer.MAX_VALUE)).isEqualTo(30_000L);
    }

    @Test
    void backoffNeverExceedsTheRefreshInterval() {
        Timing timing = new Timing(Duration.ofMinutes(1), Duration.ofSeconds(1), Duration.ofSeconds(30),
                Duration.ofSeconds(10));
        X509SvidCachingClientImpl everyThreeSeconds = client(new StubAgent(document(leaf)), timing, Duration.ofSeconds(3));
        assertThat(List.of(everyThreeSeconds.backoff(0), everyThreeSeconds.backoff(1), everyThreeSeconds.backoff(2),
                everyThreeSeconds.backoff(3))).containsExactly(1_000L, 2_000L, 3_000L, 3_000L);
        X509SvidCachingClientImpl twiceASecond = client(new StubAgent(document(leaf)), timing, Duration.ofMillis(500));
        assertThat(List.of(twiceASecond.backoff(0), twiceASecond.backoff(1))).containsExactly(500L, 500L);
    }

    @Test
    void deniedWorkloadLosesTheDocumentAtOnce() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, NO_RETRY, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isNotNull();
        agent.failure = new SpiffeAuthorizationException("PERMISSION_DENIED: no identity issued");
        agent.failuresLeft.set(Integer.MAX_VALUE);
        client.refresh();
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == null);
        // a single denial did it, the retry has not happened yet
        assertThat(agent.fetches).hasValue(2);
    }

    @Test
    void deniedWorkloadGetsTheDocumentBackWhenARetrySucceeds() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        agent.document = document(leaf);
        agent.failure = new SpiffeAuthorizationException("PERMISSION_DENIED: no identity issued");
        agent.failuresLeft.set(2);
        client.refresh();
        // the instance differs from the one of the first fetch, so the document was dropped and fetched again
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
        assertThat(agent.fetches).hasValue(4);
    }

    @Test
    void unchangedDocumentKeepsTheInstance() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        WorkloadCertificateDocument first = client.getCurrentWorkloadCertificate();
        agent.document = document(leaf); // another instance with the same certificates
        client.refresh();
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() == 2);
        await().during(Duration.ofMillis(200)).atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == first);
    }

    @Test
    void expiredAnswerIsNotAcceptedAndIsRetried() {
        StubAgent agent = new StubAgent(document(expiredLeaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 3);
        assertThat(client.firstFetch()).isNotDone();
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
        agent.document = document(leaf);
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
    }

    @Test
    void expiredAnswerDoesNotReplaceAValidDocument() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        WorkloadCertificateDocument valid = client.getCurrentWorkloadCertificate();
        agent.document = document(expiredLeaf);
        client.refresh();
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 3);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(valid);
    }

    @Test
    void documentIsNotHandedOutAfterItExpired() throws Exception {
        // X.509 times have a precision of one second, so this certificate is valid for two to three seconds
        Instant now = Instant.now();
        StubAgent agent = new StubAgent(document(certificate(now.minusSeconds(60), now.plusSeconds(3))));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == null);
    }

    @Test
    void requestThatNeverAnswersTimesOutAndIsRetried() throws Exception {
        Timing impatient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMillis(200));
        StubAgent agent = new StubAgent(document(leaf));
        agent.holdsLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, impatient, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(2);
        // the client gave up the request that never answered
        assertThat(agent.cancelled).hasValue(1);
    }

    @Test
    void clientThatThrowsIsRetriedLikeAnyOtherFailure() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        agent.throwsLeft.set(2);
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(3);
    }

    @Test
    void closeStopsThePeriodicFetchAndDropsTheDocument() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, EVERY_100_MILLIS);
        awaitFirstFetch(client);
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 3);
        client.close();
        int fetches = agent.fetches.get();
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
        await().during(Duration.ofMillis(500)).atMost(TIMEOUT).until(() -> agent.fetches.get() == fetches);
    }

    @Test
    void closeStopsTheRetries() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        agent.failuresLeft.set(Integer.MAX_VALUE);
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 3);
        client.close();
        int fetches = agent.fetches.get();
        await().during(Duration.ofMillis(600)).atMost(TIMEOUT).until(() -> agent.fetches.get() == fetches);
    }

    @Test
    void closeLeavesNoTimerBehind() throws Exception {
        // in dev mode the Vert.x instance outlives the application, so a timer that is not cancelled fires forever
        TimerTracker timers = new TimerTracker(vertx);
        StubAgent agent = new StubAgent(document(leaf));
        agent.failuresLeft.set(Integer.MAX_VALUE);
        X509SvidCachingClientImpl client = new X509SvidCachingClientImpl(agent, timers.vertx(), EVERY_100_MILLIS, FAST);
        clients.add(client);
        client.start();
        // the periodic fetch and a retry are scheduled
        await().atMost(TIMEOUT).until(() -> agent.fetches.get() >= 3);
        assertThat(timers.active()).isNotEmpty();
        client.close();
        assertThat(timers.active()).isEmpty();
    }

    @Test
    void startupWaitLeavesNoTimerBehind() throws Exception {
        TimerTracker timers = new TimerTracker(vertx);
        Timing patient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMinutes(1));
        StubAgent agent = new StubAgent(document(leaf));
        agent.holdsLeft.set(1);
        X509SvidCachingClientImpl client = new X509SvidCachingClientImpl(agent, timers.vertx(), NO_PERIODIC_FETCH,
                patient);
        clients.add(client);
        client.start();
        CompletableFuture<Void> startOfTheApplication = client.awaitFirstFetch();
        // the periodic fetch and the limit of the wait
        assertThat(timers.active()).hasSize(2);
        agent.release();
        startOfTheApplication.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        // the first document arrived, so nothing limits the wait anymore
        assertThat(timers.active()).hasSize(1);
    }

    @Test
    void closeCancelsThePendingRequestAndEndsTheWait() throws Exception {
        Timing patient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMinutes(1));
        StubAgent agent = new StubAgent(document(leaf));
        agent.holdsLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, patient, NO_PERIODIC_FETCH);
        await().atMost(TIMEOUT).until(() -> agent.pending.size() == 1);
        assertThat(client.firstFetch()).isNotDone();
        client.close();
        // an application that stops while it waits for the first document must not wait any longer
        awaitFirstFetch(client);
        assertThat(agent.cancelled).hasValue(1);
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
    }

    @Test
    void closedClientHandsOutNoDocument() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        client.close();
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
        assertThatThrownBy(() -> client.getWorkloadCertificate().await().atMost(TIMEOUT))
                .hasCauseInstanceOf(SpiffeConnectionException.class)
                .hasMessageContaining("closed");
        // a closed client does not call the Workload API
        assertThat(agent.fetches).hasValue(1);
    }

    @Test
    void getWorkloadCertificateReturnsTheCurrentDocument() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        assertThat(client.getWorkloadCertificate().await().atMost(TIMEOUT)).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(1); // the Workload API was not called again
    }

    @Test
    void getWorkloadCertificateWaitsForTheFetchThatIsRunning() throws Exception {
        // the held request must not time out during the test
        Timing patient = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ofMinutes(1));
        StubAgent agent = new StubAgent(document(leaf));
        agent.holdsLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, patient, NO_PERIODIC_FETCH);
        List<CompletableFuture<WorkloadCertificateDocument>> callers = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            callers.add(client.getWorkloadCertificate().subscribeAsCompletionStage());
        }
        assertThat(callers).noneMatch(CompletableFuture::isDone);
        agent.release();
        for (CompletableFuture<WorkloadCertificateDocument> caller : callers) {
            assertThat(caller.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)).isSameAs(agent.document);
        }
        // the callers got the document of the one request that the client sent
        assertThat(agent.fetches).hasValue(1);
    }

    @Test
    void getWorkloadCertificateFailsWithTheFailureOfTheLastFetch() {
        StubAgent agent = new StubAgent(document(leaf));
        agent.failure = new SpiffeAuthorizationException("PERMISSION_DENIED: no identity issued");
        agent.failuresLeft.set(1);
        X509SvidCachingClientImpl client = start(agent, NO_RETRY, NO_PERIODIC_FETCH);
        // the agent would answer now, but the client waits for its retry and a caller does not send a request
        assertThatThrownBy(() -> client.getWorkloadCertificate().await().atMost(TIMEOUT))
                .hasCause(agent.failure);
        assertThat(agent.fetches).hasValue(1);
        assertThat(client.getCurrentWorkloadCertificate()).isNull();
    }

    @Test
    void getWorkloadCertificateFetchesWhenTheDocumentExpiredBeforeTheNextRefresh() throws Exception {
        // X.509 times have a precision of one second, so this certificate is valid for two to three seconds
        Instant now = Instant.now();
        StubAgent agent = new StubAgent(document(certificate(now.minusSeconds(60), now.plusSeconds(3))));
        X509SvidCachingClientImpl client = start(agent, FAST, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == null);
        agent.document = document(leaf);
        // no fetch is running and the last one did not fail, so the client fetches now
        assertThat(client.getWorkloadCertificate().await().atMost(TIMEOUT)).isSameAs(agent.document);
        assertThat(client.getCurrentWorkloadCertificate()).isSameAs(agent.document);
        assertThat(agent.fetches).hasValue(2);
    }

    @Test
    void getWorkloadCertificateLooksForTheDocumentWhenItIsSubscribed() throws Exception {
        StubAgent agent = new StubAgent(document(leaf));
        X509SvidCachingClientImpl client = start(agent, NO_RETRY, NO_PERIODIC_FETCH);
        awaitFirstFetch(client);
        // an application may keep the Uni and subscribe to it again and again
        Uni<WorkloadCertificateDocument> kept = client.getWorkloadCertificate();
        assertThat(kept.await().atMost(TIMEOUT)).isSameAs(agent.document);
        agent.document = document(rotatedLeaf);
        client.refresh();
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == agent.document);
        assertThat(kept.await().atMost(TIMEOUT)).isSameAs(agent.document);
        // the Workload API no longer issues the document, so the kept Uni must not hand it out either
        agent.failure = new SpiffeAuthorizationException("PERMISSION_DENIED: no identity issued");
        agent.failuresLeft.set(Integer.MAX_VALUE);
        client.refresh();
        await().atMost(TIMEOUT).until(() -> client.getCurrentWorkloadCertificate() == null);
        assertThatThrownBy(() -> kept.await().atMost(TIMEOUT)).hasCause(agent.failure);
    }

    @Test
    void refreshIntervalMustBeAtLeastOneMillisecond() {
        StubAgent agent = new StubAgent(document(leaf));
        assertThatThrownBy(() -> client(agent, FAST, Duration.ZERO))
                .isInstanceOf(ConfigurationException.class);
        // positive, but the Vert.x timer cannot be scheduled with it
        assertThatThrownBy(() -> client(agent, FAST, Duration.ofNanos(500_000)))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("at least one millisecond");
    }

    @Test
    void requestTimeoutMustBePositive() {
        Timing noTimeout = new Timing(FAST.startupWait(), FAST.backoff(), FAST.maxBackoff(), Duration.ZERO);
        assertThatThrownBy(() -> client(new StubAgent(document(leaf)), noTimeout, NO_PERIODIC_FETCH))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("must be positive");
    }

    private X509SvidCachingClientImpl start(StubAgent agent, Timing timing, Duration refreshInterval) {
        X509SvidCachingClientImpl client = client(agent, timing, refreshInterval);
        client.start();
        return client;
    }

    private X509SvidCachingClientImpl client(StubAgent agent, Timing timing, Duration refreshInterval) {
        X509SvidCachingClientImpl client = new X509SvidCachingClientImpl(agent, vertx, refreshInterval, timing);
        clients.add(client);
        return client;
    }

    private static void awaitFirstFetch(X509SvidCachingClientImpl client) throws Exception {
        client.firstFetch().get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
    }

    // we need second precision, but SmallRye Certificate Generator currently works in days and backdates by two days
    private static X509Certificate certificate(Instant notBefore, Instant notAfter) throws Exception {
        X500Name name = new X500Name("CN=SPIFFE Workload");
        ContentSigner signer = new JcaContentSignerBuilder(KeyAlgorithm.EC_P256.signatureAlgorithm())
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name,
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(notBefore), Date.from(notAfter), name,
                keyPair.getPublic()).build(signer));
    }

    private static WorkloadCertificateDocument document(X509Certificate leaf) {
        return new Document(SPIFFE_ID, new Chain(List.of(leaf), keyPair.getPrivate()), new Bundle(List.of(leaf)));
    }

    private record Document(String subject, WorkloadCertificateChain certificateChain, WorkloadTrustBundle trustBundle)
            implements
                WorkloadCertificateDocument {
    }

    private record Chain(List<X509Certificate> chain, PrivateKey privateKey) implements WorkloadCertificateChain {

        @Override
        public List<String> chainPem() {
            return List.of();
        }

        @Override
        public String privateKeyPem() {
            return "";
        }
    }

    private record Bundle(List<X509Certificate> certificates) implements WorkloadTrustBundle {

        @Override
        public List<String> certificatesPem() {
            return List.of();
        }
    }

    // a Vert.x instance that knows which of its timers are still scheduled
    private static final class TimerTracker {

        private final Set<Long> active = new HashSet<>();
        private final Vertx vertx;

        TimerTracker(Vertx delegate) {
            this.vertx = (Vertx) Proxy.newProxyInstance(Vertx.class.getClassLoader(), new Class<?>[] { Vertx.class },
                    (proxy, method, args) -> {
                        synchronized (active) {
                            if (method.getName().equals("setTimer") && args.length == 2) {
                                @SuppressWarnings("unchecked")
                                Handler<Long> handler = (Handler<Long>) args[1];
                                // a one-shot timer is over once it fired
                                long timer = delegate.setTimer((long) args[0], id -> {
                                    synchronized (active) {
                                        active.remove(id);
                                    }
                                    handler.handle(id);
                                });
                                active.add(timer);
                                return timer;
                            }
                            Object result = method.invoke(delegate, args);
                            if (method.getName().equals("setPeriodic")) {
                                active.add((Long) result);
                            } else if (method.getName().equals("cancelTimer")) {
                                active.remove((Long) args[0]);
                            }
                            return result;
                        }
                    });
        }

        Vertx vertx() {
            return vertx;
        }

        Set<Long> active() {
            synchronized (active) {
                return Set.copyOf(active);
            }
        }
    }

    // the fake agent: throws, holds the request, fails it, or answers with the current document, in this order
    private static final class StubAgent implements X509SvidClient {

        final AtomicInteger fetches = new AtomicInteger();
        final AtomicInteger cancelled = new AtomicInteger();
        final AtomicInteger throwsLeft = new AtomicInteger();
        final AtomicInteger holdsLeft = new AtomicInteger();
        final AtomicInteger failuresLeft = new AtomicInteger();
        final List<UniEmitter<? super WorkloadCertificateDocument>> pending = new CopyOnWriteArrayList<>();
        volatile WorkloadCertificateDocument document;
        volatile Throwable failure = new SpiffeConnectionException("Failed to connect to SPIRE agent");

        StubAgent(WorkloadCertificateDocument document) {
            this.document = document;
        }

        @Override
        public Uni<WorkloadCertificateDocument> getWorkloadCertificate() {
            fetches.incrementAndGet();
            if (takeOne(throwsLeft)) {
                throw new IllegalStateException("This client throws instead of returning a failed Uni");
            }
            return Uni.createFrom().emitter(emitter -> {
                if (takeOne(holdsLeft)) {
                    pending.add(emitter);
                    // a request that is still pending when it terminates was cancelled by the subscriber
                    emitter.onTermination(() -> {
                        if (pending.remove(emitter)) {
                            cancelled.incrementAndGet();
                        }
                    });
                } else if (takeOne(failuresLeft)) {
                    emitter.fail(failure);
                } else {
                    emitter.complete(document);
                }
            });
        }

        void release() {
            for (UniEmitter<? super WorkloadCertificateDocument> emitter : pending) {
                if (pending.remove(emitter)) {
                    emitter.complete(document);
                }
            }
        }

        private static boolean takeOne(AtomicInteger left) {
            return left.getAndUpdate(n -> n > 0 ? n - 1 : 0) > 0;
        }
    }
}
