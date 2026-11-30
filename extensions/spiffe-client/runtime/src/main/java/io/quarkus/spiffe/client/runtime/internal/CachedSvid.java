package io.quarkus.spiffe.client.runtime.internal;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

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
 * <p>
 * Only one request to the Workload API runs at a time. A caller that finds no SVID gets the result of that request and
 * never sends a request of its own.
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
    private final AtomicReference<Current<T>> current = new AtomicReference<>();
    // The request that is running, or the last one that ended. It completes without a failure when the request brought
    // the SVID. A refresh is skipped while the request is running, and after it failed: then its retry comes next,
    // unless the failure must not be retried.
    private final AtomicReference<CompletableFuture<Void>> lastRequest = new AtomicReference<>(
            CompletableFuture.completedFuture(null));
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
     * Called when the Workload API rejected the request in a way that must not be retried. The SVID is not requested
     * again, and the caching client reports the failure.
     */
    protected abstract void stopped(Throwable failure);

    /**
     * Returns the SVID without calling the Workload API, {@code null} if there is none or if it expired.
     */
    T current() {
        Current<T> current = this.current.get();
        if (current == null) {
            return null;
        }
        if (Instant.now().isAfter(current.expiry)) {
            // the expired SVID is not kept any longer, but an SVID that arrives at this moment stays
            if (this.current.compareAndSet(current, null)) {
                log.warnf("The %s expired at %s and no new one was fetched. The client holds no valid %s until a new one"
                        + " arrives.", name, current.expiry, name);
            }
            return null;
        }
        return current.svid;
    }

    /**
     * Returns the SVID. If there is none, or if it expired, the result is that of the request to the Workload API that is
     * running. While a failed request waits for its retry, and after a failure that must not be retried, the result is
     * that failure.
     */
    Uni<T> get() {
        // deferred, so that every subscription looks for the SVID at its own time
        return Uni.createFrom().deferred(() -> {
            T svid = current();
            if (svid != null) {
                return Uni.createFrom().item(svid);
            }
            if (closed) {
                return Uni.createFrom().failure(noSvid());
            }
            // no request is running when the SVID expired before the next refresh
            refresh();
            return result(lastRequest.get());
        });
    }

    /**
     * Requests the SVID from the Workload API and retries until the request succeeds. Does nothing while a request is
     * running, while a failed request waits for its retry, and after a failure that must not be retried.
     */
    void refresh() {
        CompletableFuture<Void> last = lastRequest.get();
        if (closed || !last.isDone() || last.isCompletedExceptionally()) {
            return;
        }
        CompletableFuture<Void> next = new CompletableFuture<>();
        if (lastRequest.compareAndSet(last, next)) {
            send(next, 0);
        }
    }

    void close() {
        closed = true;
        vertx.cancelTimer(retryTimer);
        Cancellable pendingRequest = this.pendingRequest;
        if (pendingRequest != null) {
            pendingRequest.cancel();
        }
        current.set(null);
        // the cancelled request never ends, and nobody must wait for it
        lastRequest.get().completeExceptionally(noSvid());
    }

    // doubles from the first delay up to the longest delay
    long backoff(int retry) {
        long max = Math.max(1, maxBackoff.toMillis());
        long first = Math.max(1, Math.min(backoff.toMillis(), max));
        return retry >= Long.numberOfLeadingZeros(first) - 1 ? max : Math.min(first << retry, max);
    }

    private void send(CompletableFuture<Void> outcome, int retry) {
        if (closed) {
            outcome.completeExceptionally(noSvid());
            return;
        }
        Cancellable request = request().subscribe().with(svid -> {
            if (failing) {
                failing = false;
                log.infof("Fetching the %s from the Workload API works again", name);
            }
            outcome.complete(null);
        }, failure -> {
            // first, so that a denied SVID is dropped before a caller learns about the failure
            failed(failure, retry);
            outcome.completeExceptionally(failure);
        });
        pendingRequest = request;
        if (closed) {
            // closed while the request was sent
            request.cancel();
            outcome.completeExceptionally(noSvid());
        }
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
        Current<T> previous = current.get();
        if (previous != null && unchanged(previous.svid, svid)) {
            log.tracef("The %s is unchanged", name);
            return Uni.createFrom().item(previous.svid);
        }
        current.set(new Current<>(svid, expiry));
        if (closed) {
            // closed while this request completed, a closed client must not hand out an SVID
            current.set(null);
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
            dropped = current.getAndSet(null) != null;
        }
        if (SpiffeClientImpl.isUnrecoverable(failure)) {
            // SPIFFE Workload Endpoint 6 and appendix A: the client reports the error and does not retry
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
        retryTimer = vertx.setTimer(backoff(retry), ignored -> {
            CompletableFuture<Void> next = new CompletableFuture<>();
            lastRequest.set(next);
            send(next, nextRetry);
        });
        if (closed) {
            // closed while the retry was scheduled
            vertx.cancelTimer(retryTimer);
        }
    }

    // the SVID once the request has ended
    private Uni<T> result(CompletableFuture<Void> outcome) {
        return Uni.createFrom().emitter(emitter -> outcome.whenComplete((ignored, failure) -> {
            if (failure != null) {
                emitter.fail(failure);
                return;
            }
            T svid = current();
            if (svid != null) {
                emitter.complete(svid);
            } else {
                emitter.fail(noSvid());
            }
        }));
    }

    private SpiffeConnectionException noSvid() {
        return new SpiffeConnectionException("The client holds no " + name + (closed ? " because it is closed" : ""));
    }

    private record Current<T>(T svid, Instant expiry) {
    }
}
