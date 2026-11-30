package io.quarkus.spiffe.svid.x509;

import io.quarkus.spiffe.client.SpiffeAuthorizationException;
import io.quarkus.spiffe.client.SpiffeConnectionException;
import io.smallrye.common.annotation.Experimental;
import io.smallrye.mutiny.Uni;

/**
 * Client for the X.509-SVID profile of the SPIFFE Workload API that keeps the current X.509-SVID in memory.
 * <p>
 * The client fetches the X.509-SVID when the application starts, and then again every
 * {@code quarkus.spiffe-client.x509-svid.refresh-interval}.
 * <p>
 * The client holds no X.509-SVID when it could not fetch one, when the X.509-SVID expired, or when the SPIRE Agent no
 * longer issues it to the workload.
 */
@Experimental("This API is currently experimental and might get changed")
public interface X509SvidCachingClient extends X509SvidClient {

    /**
     * Returns the X.509 workload certificate document (X.509-SVID) that this client holds. This method does not call the
     * SPIRE Agent and does not block.
     *
     * @return the current {@link WorkloadCertificateDocument}, or {@code null} if this client holds no X.509-SVID
     */
    WorkloadCertificateDocument getCurrentWorkloadCertificate();

    /**
     * Returns the X.509 workload certificate document (X.509-SVID) that this client holds.
     * <p>
     * If this client holds no X.509-SVID, the returned {@link Uni} waits for the fetch that this client is running. If
     * the last fetch failed and this client has not fetched again yet, the returned {@link Uni} fails with the failure
     * of that fetch.
     *
     * @return a {@link Uni} that emits a single {@link WorkloadCertificateDocument}, never {@code null}; fails with
     *         {@link SpiffeAuthorizationException} when the workload is not authorized for any
     *         identity, or {@link SpiffeConnectionException} when the SPIRE Agent is unreachable
     */
    @Override
    Uni<WorkloadCertificateDocument> getWorkloadCertificate();

}
