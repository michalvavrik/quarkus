package io.quarkus.spiffe.client.deployment.test;

import jakarta.enterprise.event.Observes;

import io.quarkus.spiffe.svid.x509.WorkloadCertificateDocument;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.vertx.ext.web.Router;

class X509SvidCachingClientRoutes {

    void routes(@Observes Router router, X509SvidCachingClient x509SvidCachingClient) {
        // the routes are registered while the application starts
        WorkloadCertificateDocument x509SvidAtStartup = x509SvidCachingClient.getCurrentWorkloadCertificate();
        router.get("/x509-svid").handler(rc -> {
            WorkloadCertificateDocument current = x509SvidCachingClient.getCurrentWorkloadCertificate();
            rc.end("before " + (x509SvidAtStartup == null ? null : x509SvidAtStartup.subject()) + " "
                    + (current == null ? null : current.subject()));
        });
    }
}
