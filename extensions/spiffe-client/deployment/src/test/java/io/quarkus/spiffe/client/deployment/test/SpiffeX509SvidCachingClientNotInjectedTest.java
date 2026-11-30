package io.quarkus.spiffe.client.deployment.test;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.logging.Level;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.arc.Arc;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.quarkus.test.QuarkusExtensionTest;

/**
 * An application that does not inject the caching client must not fetch the X.509-SVID. The SPIFFE Dev Service of this
 * test does not issue X.509-SVIDs, so both the Dev Service and the caching client would log a warning about a fetch.
 */
class SpiffeX509SvidCachingClientNotInjectedTest {

    @RegisterExtension
    static final QuarkusExtensionTest CONFIG = new QuarkusExtensionTest()
            .setLogRecordPredicate(record -> record.getLevel().intValue() >= Level.WARNING.intValue()
                    && record.getLoggerName().startsWith("io.quarkus.spiffe.client"))
            .assertLogRecords(records -> assertThat(records).isEmpty());

    @Test
    void cachingClientBeanDoesNotExist() {
        assertThat(Arc.container().select(X509SvidCachingClient.class).isResolvable()).isFalse();
        assertThat(Arc.container().select(X509SvidClient.class).isResolvable()).isTrue();
    }
}
