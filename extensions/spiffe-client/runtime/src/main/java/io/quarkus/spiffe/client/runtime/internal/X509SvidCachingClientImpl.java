package io.quarkus.spiffe.client.runtime.internal;

import static io.quarkus.spiffe.client.runtime.internal.SpiffeClientConfig.X509SvidConfig.DEFAULT_REFRESH_INTERVAL;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.jboss.logging.Logger;

import io.quarkus.core.AsyncVoidStartContext;
import io.quarkus.core.StartContext;
import io.quarkus.runtime.configuration.ConfigurationException;
import io.quarkus.runtime.configuration.DurationConverter;
import io.quarkus.spiffe.client.runtime.internal.SpiffeClientConfig.X509SvidConfig;
import io.quarkus.spiffe.svid.x509.WorkloadCertificateDocument;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Vertx;

public final class X509SvidCachingClientImpl implements X509SvidCachingClient {

    private static final Logger LOG = Logger.getLogger(X509SvidCachingClientImpl.class);
    private static final String REFRESH_INTERVAL_PROPERTY = "quarkus.spiffe-client.x509-svid.refresh-interval";
    private static final String REQUEST_TIMEOUT_PROPERTY = "quarkus.spiffe-client.request-timeout";
    private static final long NO_TIMER = -1;

    private final Vertx vertx;
    private final Duration refreshInterval;
    private final Duration startupWait;
    private final CachedSvid<WorkloadCertificateDocument> x509Svid;
    // completes when the first fetch is over: the first X.509-SVID arrived, or the client stopped fetching
    private final CompletableFuture<Void> firstFetch = new CompletableFuture<>();
    private volatile boolean closed;
    private volatile Duration warnedLifetime;
    private volatile long refreshTimer = NO_TIMER;

    X509SvidCachingClientImpl(X509SvidClient delegate, Vertx vertx, Duration refreshInterval, Timing timing) {
        if (refreshInterval.toMillis() < 1) {
            throw new ConfigurationException("The X.509-SVID refresh interval must be at least one millisecond, got "
                    + refreshInterval, Set.of(REFRESH_INTERVAL_PROPERTY));
        }
        if (timing.requestTimeout().isZero() || timing.requestTimeout().isNegative()) {
            throw new ConfigurationException("The request timeout of the SPIFFE Workload API must be positive, got "
                    + timing.requestTimeout(), Set.of(REQUEST_TIMEOUT_PROPERTY));
        }
        this.vertx = vertx;
        this.refreshInterval = refreshInterval;
        this.startupWait = timing.startupWait();
        this.x509Svid = new X509CachedSvid(delegate, timing);
    }

    public static X509SvidCachingClient create(StartContext context, Vertx vertx, SpiffeClientConfig config,
            X509SvidClient x509SvidClient) {
        X509SvidCachingClientImpl client = new X509SvidCachingClientImpl(x509SvidClient, vertx,
                config.x509Svid().refreshInterval(), new Timing(config.requestTimeout()));
        context.onStop(client::close);
        client.start();
        return client;
    }

    /**
     * Completes the start of the application when the first fetch is over. The start does not wait longer than a
     * minute for it, the application then starts without the X.509-SVID.
     */
    public static void awaitFirstFetch(AsyncVoidStartContext context, X509SvidCachingClient client) {
        ((X509SvidCachingClientImpl) client).awaitFirstFetch().thenRun(context::startComplete);
    }

    /**
     * Fails the start of an application that sets the refresh interval, although it has no caching client. The
     * configuration has no effect then, and the user should know about it.
     */
    public static void failIfRefreshIntervalIsSet(X509SvidConfig config) {
        Duration refreshInterval = config.refreshInterval();
        if (!refreshInterval.equals(DurationConverter.parseDuration(DEFAULT_REFRESH_INTERVAL))) {
            throw new ConfigurationException("The '" + REFRESH_INTERVAL_PROPERTY + "' configuration property is set to "
                    + refreshInterval + ", but the application does not inject the X509SvidCachingClient, so nothing"
                    + " fetches the X.509-SVID. Inject the X509SvidCachingClient or remove the property.",
                    Set.of(REFRESH_INTERVAL_PROPERTY));
        }
    }

    void start() {
        refreshTimer = vertx.setPeriodic(refreshInterval.toMillis(), ignored -> refresh());
        if (closed) {
            // closed while the timer was registered
            vertx.cancelTimer(refreshTimer);
            return;
        }
        refresh();
    }

    @Override
    public WorkloadCertificateDocument getCurrentWorkloadCertificate() {
        return x509Svid.current();
    }

    @Override
    public Uni<WorkloadCertificateDocument> getWorkloadCertificate() {
        return x509Svid.get();
    }

    void close() {
        closed = true;
        vertx.cancelTimer(refreshTimer);
        x509Svid.close();
        // the application must not wait for a client that is closed
        firstFetch.complete(null);
    }

    CompletableFuture<Void> firstFetch() {
        return firstFetch;
    }

    // completes when the first fetch is over, or when the application has waited long enough for it
    CompletableFuture<Void> awaitFirstFetch() {
        return firstFetch.copy().orTimeout(startupWait.toMillis(), TimeUnit.MILLISECONDS).exceptionally(timeout -> {
            LOG.warnf("No X.509-SVID was obtained from the Workload API within %s. The application starts without it and"
                    + " the client keeps fetching.", startupWait);
            return null;
        });
    }

    // the periodic fetch
    void refresh() {
        x509Svid.refresh();
    }

    long backoff(int retry) {
        return x509Svid.backoff(retry);
    }

    /**
     * @param startupWait how long the start of the application waits for the first X.509-SVID
     * @param backoff the delay before the first retry of a failed request
     * @param maxBackoff the longest delay between two retries
     * @param requestTimeout the deadline of a single request to the Workload API
     */
    record Timing(Duration startupWait, Duration backoff, Duration maxBackoff, Duration requestTimeout) {

        Timing(Duration requestTimeout) {
            this(Duration.ofMinutes(1), Duration.ofSeconds(1), Duration.ofSeconds(30), requestTimeout);
        }
    }

    private final class X509CachedSvid extends CachedSvid<WorkloadCertificateDocument> {

        private final X509SvidClient delegate;

        private X509CachedSvid(X509SvidClient delegate, Timing timing) {
            super("X.509-SVID", LOG, vertx, timing.backoff(), getMaxBackoff(timing, refreshInterval), timing.requestTimeout());
            this.delegate = delegate;
        }

        @Override
        protected Uni<WorkloadCertificateDocument> fetch() {
            return delegate.getWorkloadCertificate();
        }

        @Override
        protected Instant expiry(WorkloadCertificateDocument document) {
            return leaf(document).getNotAfter().toInstant();
        }

        @Override
        protected boolean unchanged(WorkloadCertificateDocument current, WorkloadCertificateDocument fetched) {
            return current.certificateChain().chain().equals(fetched.certificateChain().chain())
                    && current.trustBundle().certificates().equals(fetched.trustBundle().certificates());
        }

        @Override
        protected void updated(WorkloadCertificateDocument document) {
            warnAboutRefreshInterval(leaf(document));
            firstFetch.complete(null);
        }

        @Override
        protected void stopped(Throwable failure) {
            vertx.cancelTimer(refreshTimer);
            LOG.warnf("The Workload API rejected the X.509-SVID request (%s). The request is not retried, so the client"
                    + " fetches no X.509-SVID until the application restarts. Check that"
                    + " 'quarkus.spiffe-client.endpoint-socket' points to a Workload API that issues X.509-SVIDs,"
                    + " which the SPIFFE Dev Service does not.", failure.getMessage());
            firstFetch.complete(null);
        }

        private void warnAboutRefreshInterval(X509Certificate leaf) {
            // the agent rotates at about half of the lifetime, a quarter leaves at least one fetch after the latest rotation
            Duration lifetime = Duration.between(leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant());
            if (refreshInterval.compareTo(lifetime.dividedBy(4)) > 0 && !lifetime.equals(warnedLifetime)) {
                warnedLifetime = lifetime;
                LOG.warnf("The X.509-SVID refresh interval %s exceeds a quarter of the X.509-SVID lifetime %s. A rotated"
                        + " X.509-SVID may not be fetched before the current one expires, lower '%s'.", refreshInterval,
                        lifetime, REFRESH_INTERVAL_PROPERTY);
            }
        }

        private static X509Certificate leaf(WorkloadCertificateDocument document) {
            return document.certificateChain().chain().getFirst();
        }

        private static Duration getMaxBackoff(Timing timing, Duration refreshInterval) {
            // a retry never waits longer than the refresh interval, so the retries are at least as frequent as the periodic
            // fetches that they replace
            return timing.maxBackoff().compareTo(refreshInterval) > 0 ? refreshInterval : timing.maxBackoff();
        }
    }
}
