package io.quarkus.vertx.http.security;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.arc.runtime.BeanContainer;
import io.quarkus.core.deployment.service.impl.ServiceMetadataBuildItem;
import io.quarkus.core.deployment.service.impl.ServiceRegistrarImpl;
import io.quarkus.deployment.builditem.MainBytecodeRecorderBuildItem;
import io.quarkus.security.test.utils.TestIdentityController;
import io.quarkus.security.test.utils.TestIdentityProvider;
import io.quarkus.test.QuarkusExtensionTest;
import io.quarkus.vertx.http.runtime.security.FormAuthenticationMechanism;
import io.quarkus.vertx.http.runtime.security.PersistentLoginManager;

class FluentApiFormAuthMechanismServiceTest {

    @RegisterExtension
    static final QuarkusExtensionTest test = new QuarkusExtensionTest()
            .withApplicationRoot(jar -> jar
                    .addClasses(TestIdentityProvider.class, TestIdentityController.class, FormAuthConsumer.class))
            .addBuildChainCustomizer(builder -> builder
                    .addBuildStep(context -> new ServiceRegistrarImpl(context::produce, context::produce,
                            context::produce, context::produce, context::produce, "form-auth-consumer")
                            .forService("form-auth-consumer")
                            .request(FormAuthenticationMechanism.class)
                            .require(BeanContainer.class)
                            .onStart((ctx, mechanism, beanContainer) -> {
                                beanContainer.beanInstance(FormAuthConsumer.class).loginManager = mechanism.orElseThrow()
                                        .getLoginManager();
                            }))
                    .produces(MainBytecodeRecorderBuildItem.class)
                    .produces(ServiceMetadataBuildItem.class)
                    .build());

    @Inject
    FormAuthConsumer formAuthConsumer;

    @Test
    void consumeMechanismSetUpWithHttpSecurity() {
        assertThat(formAuthConsumer.loginManager).isSameAs(formAuthConsumer.mechanism.getLoginManager());
    }

    @Singleton
    public static class FormAuthConsumer {

        public volatile PersistentLoginManager loginManager;
        volatile FormAuthenticationMechanism mechanism;

        void configure(@Observes HttpSecurity httpSecurity) {
            mechanism = (FormAuthenticationMechanism) Form.builder().build();
            httpSecurity.mechanism(mechanism);
        }
    }
}
