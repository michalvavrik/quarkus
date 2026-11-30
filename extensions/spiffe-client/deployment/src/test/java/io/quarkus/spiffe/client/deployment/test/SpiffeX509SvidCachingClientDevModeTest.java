package io.quarkus.spiffe.client.deployment.test;

import static io.quarkus.spiffe.client.deployment.test.SpiffeX509TestResource.DEFAULT_SPIFFE_ID;
import static org.hamcrest.Matchers.is;

import java.util.List;

import org.jboss.shrinkwrap.api.asset.StringAsset;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.builder.Version;
import io.quarkus.maven.dependency.Dependency;
import io.quarkus.test.QuarkusDevModeTest;
import io.quarkus.test.common.QuarkusTestResource;
import io.restassured.RestAssured;

@QuarkusTestResource(SpiffeX509TestResource.class)
public class SpiffeX509SvidCachingClientDevModeTest {

    @RegisterExtension
    static final QuarkusDevModeTest TEST = new QuarkusDevModeTest()
            .withApplicationRoot(root -> root.addClass(X509SvidCachingClientRoutes.class)
                    .addAsResource(new StringAsset("""
                            quarkus.spiffe-client.endpoint-socket=${x509.quarkus.spiffe-client.endpoint-socket}
                            quarkus.spiffe-client.x509-svid.refresh-interval=1s
                            """), "application.properties"))
            .setForcedDependencies(List.of(
                    Dependency.of("io.quarkus", "quarkus-vertx-http-deployment", Version.getVersion())));

    @Test
    void x509SvidIsAvailableBeforeAndAfterLiveReload() {
        RestAssured.get("/x509-svid").then().statusCode(200)
                .body(is("before " + DEFAULT_SPIFFE_ID + " " + DEFAULT_SPIFFE_ID));
        TEST.modifySourceFile(X509SvidCachingClientRoutes.class, source -> source.replace("\"before \"", "\"after \""));
        // the restarted application has a new client, which fetched the X.509-SVID before the routes were registered
        RestAssured.get("/x509-svid").then().statusCode(200)
                .body(is("after " + DEFAULT_SPIFFE_ID + " " + DEFAULT_SPIFFE_ID));
    }
}
