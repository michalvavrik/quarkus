package io.quarkus.spiffe.client.deployment.test;

import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.CONFIG_PREFIX_ARG;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.DEFAULT_SPIFFE_ID;
import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.UNAVAILABLE_REQUESTS_ARG;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.logging.LogRecord;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.runtime.StartupEvent;
import io.quarkus.spiffe.svid.x509.WorkloadCertificateDocument;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.common.ResourceArg;

/**
 * The Workload API is not ready when the application starts: it rejects the first two requests. The start of the
 * application must wait for the retries, so that the application beans find the X.509-SVID.
 */
@QuarkusTestResource(value = SpiffeX509TestResource.class, initArgs = {
        @ResourceArg(name = CONFIG_PREFIX_ARG, value = "x509-not-ready"),
        @ResourceArg(name = UNAVAILABLE_REQUESTS_ARG, value = "2") })
class SpiffeX509SvidCachingClientStartupTest {

    private static final String LOG_CATEGORY = "io.quarkus.spiffe.client.runtime.internal.X509SvidCachingClientImpl";

    @RegisterExtension
    static final QuarkusExtensionTest CONFIG = new QuarkusExtensionTest()
            .withApplicationRoot(root -> root.addClass(StartupObserver.class))
            .overrideRuntimeConfigKey("quarkus.spiffe-client.endpoint-socket",
                    "${x509-not-ready.quarkus.spiffe-client.endpoint-socket}")
            .setLogRecordPredicate(record -> LOG_CATEGORY.equals(record.getLoggerName()))
            // the first request failed and a retry succeeded, both before the startup event
            .assertLogRecords(records -> assertThat(records).extracting(LogRecord::getMessage)
                    .anyMatch(message -> message.contains("the client keeps fetching"))
                    .anyMatch(message -> message.contains("works again")));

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

    @Test
    void applicationStartWaitsForTheFirstX509Svid() {
        assertThat(startupObserver.x509SvidAtStartup()).isNotNull();
        assertThat(startupObserver.x509SvidAtStartup().subject()).isEqualTo(DEFAULT_SPIFFE_ID);
    }
}
