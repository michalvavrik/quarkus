package io.quarkus.resteasy.reactive.server.test.security.authzpolicy;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.vertx.http.security.AuthorizationPolicy;

/**
 * Validate that an annotation annotated with the {@link AuthorizationPolicy} annotation must be indexed.
 */
class MetaAnnotationNotIndexedValidationFailureTest {

    @RegisterExtension
    static final QuarkusExtensionTest runner = new QuarkusExtensionTest()
            // ForbidAllButViewer is on the classpath, but it is not indexed, because it is not part of the application
            .setAllowTestClassOutsideDeployment(true)
            .withApplicationRoot((jar) -> jar.addClasses(NotIndexedMetaAnnotationResource.class))
            .assertException(t -> assertThat(t.getMessage())
                    .contains("Annotation '" + AbstractAuthorizationPolicyTest.ForbidAllButViewer.class.getName()
                            + "' is a meta-annotation of the '" + AuthorizationPolicy.class.getName()
                            + "' security annotation, but it is not indexed")
                    .contains("https://quarkus.io/guides/cdi-reference#bean_discovery")
                    .contains("AdditionalIndexedClassesBuildItem"));

    @Test
    void runValidationTest() {
        // must be here in order to run validation
    }

    @Path("not-indexed-meta-annotation")
    public static class NotIndexedMetaAnnotationResource {

        @AbstractAuthorizationPolicyTest.ForbidAllButViewer
        @GET
        public String notIndexed() {
            return "ignored";
        }

    }
}
