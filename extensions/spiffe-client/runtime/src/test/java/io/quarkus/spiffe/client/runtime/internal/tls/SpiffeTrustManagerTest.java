package io.quarkus.spiffe.client.runtime.internal.tls;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import org.junit.jupiter.api.Test;

import io.quarkus.spiffe.svid.x509.X509Svid;

class SpiffeTrustManagerTest {

    private final SpiffeTrustManager trustManager = new SpiffeTrustManager(() -> null, "spiffe-test",
            X509Svid.SAME_TRUST_DOMAIN);

    @Test
    void checksWithoutTheNegotiatedProtocolAreRejected() {
        // a caller that only knows the chain, such as the CRL wrapper of Vert.x, cannot tell that TLS 1.3 is in use
        assertThatThrownBy(() -> trustManager.checkClientTrusted(new X509Certificate[0], "UNKNOWN"))
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("rejected the client: the negotiated protocol version is unknown");
        assertThatThrownBy(() -> trustManager.checkServerTrusted(new X509Certificate[0], "UNKNOWN"))
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("rejected the server: the negotiated protocol version is unknown");
    }
}
