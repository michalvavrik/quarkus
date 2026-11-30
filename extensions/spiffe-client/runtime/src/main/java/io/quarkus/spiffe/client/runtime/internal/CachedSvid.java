package io.quarkus.spiffe.client.runtime.internal;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;

import org.jboss.logging.Logger;

import io.quarkus.spiffe.client.SpiffeAuthorizationException;
import io.quarkus.spiffe.client.SpiffeConnectionException;
import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.subscription.Cancellable;
import io.vertx.core.Vertx;

/**
 * An SVID that a caching client keeps in memory. This is what the caching clients of the SVID types have in common:
 * a request to the Workload API has a deadline, a failed request is retried, the SVID that the Workload API denies is
 * dropped, and the SVID is handed out until it expires. The caching client decides when the SVID is refreshed.
 */
abstract class CachedSvid<T> {

    // the name of the SVID type in the log messages, for example X.509-SVID
    private final String name;
    // the logger of the caching client, so that all messages of a caching client have one category
    private final Logger log;
    private final Vertx vertx;
    private final Duration backoff;
    private final Duration maxBackoff;
    private final Duration requestTimeout;
    // one refresh at a time: a refresh is skipped while the previous one is running or waiting for its retry
    private final AtomicBoolean refreshing = new AtomicBoolean();
    private volatile Current<T> current;
    private volatile boolean closed;
    private volatile boolean failing; // the first failure is a warning, the recovery an info, the rest debug
    private volatile long retryTimer = -1;
    private volatile Cancellable pendingRequest;

    /**
     * @param backoff the delay before the first retry of a failed request, each further retry doubles it
     * @param maxBackoff the longest delay between two retries
     * @param requestTimeout the deadline of a single request to the Workload API
     */
    CachedSvid(String name, Logger log, Vertx vertx, Duration backoff, Duration maxBackoff, Duration requestTimeout) {
        this.name = name;
        this.log = log;
        this.vertx = vertx;
        this.backoff = backoff;
        this.maxBackoff = maxBackoff;
        this.requestTimeout = requestTimeout;
    }

    /**
     * Requests the SVID from the Workload API.
     */
    protected abstract Uni<T> fetch();

    /**
     * Returns the time after which the SVID must not be handed out.
     */
    protected abstract Instant expiry(T svid);

    /**
     * Whether the fetched SVID is the one that is already kept. The kept instance stays in place then.
     */
    protected abstract boolean unchanged(T current, T fetched);

    /**
     * Called when a fetched SVID replaced the one that was kept, or when the first SVID arrived.
     */
    protected abstract void updated(T svid);

    /**
     * Called when the Workload API rejected the request in a way that must not be retried. No refresh is running
     * anymore, and the caching client reports the failure and decides whether it refreshes the SVID again.
     */
    protected abstract void stopped(Throwable failure);

    /**
     * Returns the SVID without calling the Workload API, {@code null} if there is none or if it expired.
     */
    T current() {
        Current<T> current = this.current;
        if (current == null) {
            return null;
        }
        if (Instant.now().isAfter(current.expiry)) {
            if (current.expiryWarned.compareAndSet(false, true)) {
                log.warnf("The %s expired at %s and no new one was fetched. The client holds no valid %s until a new one"
                        + " arrives.", name, current.expiry, name);
            }
            return null;
        }
        return current.svid;
    }

    /**
     * Returns the SVID, and requests it from the Workload API if there is none or if it expired.
     */
    Uni<T> get() {
        T svid = current();
        if (svid != null) {
            return Uni.createFrom().item(svid);
        }
        return request();
    }

    /**
     * Requests the SVID from the Workload API and retries until the request succeeds.
     */
    void refresh() {
        if (closed || !refreshing.compareAndSet(false, true)) {
            return;
        }
        refresh(0);
    }

    void close() {
        closed = true;
        vertx.cancelTimer(retryTimer);
        Cancellable pendingRequest = this.pendingRequest;
        if (pendingRequest != null) {
            pendingRequest.cancel();
        }
        current = null;
    }

    // doubles from the first delay up to the longest delay
    long backoff(int retry) {
        long max = Math.max(1, maxBackoff.toMillis());
        long first = Math.max(1, Math.min(backoff.toMillis(), max));
        return retry >= Long.numberOfLeadingZeros(first) - 1 ? max : Math.min(first << retry, max);
    }

    private void refresh(int retry) {
        if (closed) {
            return;
        }
        pendingRequest = request().subscribe().with(svid -> {
            if (failing) {
                failing = false;
                log.infof("Fetching the %s from the Workload API works again", name);
            }
            refreshing.set(false);
        }, failure -> failed(failure, retry));
    }

    // a single request with a deadline
    private Uni<T> request() {
        // deferred, so that a fetch which throws instead of returning a failed Uni is handled as any other failure
        return Uni.createFrom().deferred(this::fetch)
                .ifNoItem().after(requestTimeout)
                .failWith(() -> new SpiffeConnectionException(
                        "The Workload API did not answer the " + name + " request within " + requestTimeout))
                .onItem().transformToUni(this::keep);
    }

    // keeps the fetched SVID, unless it expired, or it is the one that is already kept
    private Uni<T> keep(T svid) {
        Instant expiry = expiry(svid);
        if (Instant.now().isAfter(expiry)) {
            return Uni.createFrom().failure(
                    new SpiffeConnectionException("The Workload API returned the " + name + " that expired at " + expiry));
        }
        if (closed) {
            return Uni.createFrom().item(svid);
        }
        Current<T> previous = current;
        if (previous != null && unchanged(previous.svid, svid)) {
            log.tracef("The %s is unchanged", name);
            return Uni.createFrom().item(previous.svid);
        }
        current = new Current<>(svid, expiry);
        if (closed) {
            // closed while this request completed, a closed client must not hand out an SVID
            current = null;
            return Uni.createFrom().item(svid);
        }
        log.debugf("The %s is valid until %s", name, expiry);
        updated(svid);
        return Uni.createFrom().item(svid);
    }

    private void failed(Throwable failure, int retry) {
        if (closed) {
            return;
        }
        boolean dropped = false;
        if (failure instanceof SpiffeAuthorizationException) {
            // SPIFFE Workload API 5.2.1: a client should cease using the SVID that the Workload API no longer issues
            // to it
            dropped = current != null;
            current = null;
        }
        if (SpiffeClientImpl.isUnrecoverable(failure)) {
            // SPIFFE Workload Endpoint 6 and appendix A: the client reports the error and does not retry
            refreshing.set(false);
            stopped(failure);
            return;
        }
        if (dropped) {
            failing = true;
            log.warnf("The Workload API no longer issues the %s to this workload (%s). The client dropped the %s and"
                    + " keeps fetching.", name, failure.getMessage(), name);
        } else if (!failing) {
            failing = true;
            log.warnf(failure, "Fetching the %s from the Workload API failed, the client keeps fetching", name);
        } else {
            log.debugf(failure, "Fetching the %s from the Workload API keeps failing", name);
        }
        // the retry count only selects the delay, it must not overflow during a long outage
        int nextRetry = retry == Integer.MAX_VALUE ? retry : retry + 1;
        retryTimer = vertx.setTimer(backoff(retry), ignored -> refresh(nextRetry));
        if (closed) {
            // closed while the retry was scheduled
            vertx.cancelTimer(retryTimer);
        }
    }

    private record Current<T>(T svid, Instant expiry, AtomicBoolean expiryWarned) {

        Current(T svid, Instant expiry) {
            this(svid, expiry, new AtomicBoolean());
        }
    }
}
