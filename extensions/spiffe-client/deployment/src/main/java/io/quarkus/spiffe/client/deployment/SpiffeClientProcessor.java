package io.quarkus.spiffe.client.deployment;

import java.util.function.BooleanSupplier;

import jakarta.inject.Singleton;

import org.jboss.jandex.DotName;

import io.quarkus.arc.deployment.BeanDiscoveryFinishedBuildItem;
import io.quarkus.arc.deployment.SyntheticBeanBuildItem;
import io.quarkus.arc.processor.InjectionPointInfo;
import io.quarkus.core.Phase;
import io.quarkus.core.deployment.service.ServiceRegistrar;
import io.quarkus.deployment.annotations.BuildProducer;
import io.quarkus.deployment.annotations.BuildStep;
import io.quarkus.deployment.builditem.FeatureBuildItem;
import io.quarkus.deployment.builditem.ServiceStartBuildItem;
import io.quarkus.spiffe.client.SpiffeClient;
import io.quarkus.spiffe.client.runtime.internal.SpiffeClientConfig;
import io.quarkus.spiffe.client.runtime.internal.SpiffeClientImpl;
import io.quarkus.spiffe.client.runtime.internal.X509SvidCachingClientImpl;
import io.quarkus.spiffe.svid.jwt.JwtSvidClient;
import io.quarkus.spiffe.svid.x509.X509SvidCachingClient;
import io.quarkus.spiffe.svid.x509.X509SvidClient;
import io.vertx.core.Vertx;

final class SpiffeClientProcessor {

    private static final DotName X509_SVID_CACHING_CLIENT_NAME = DotName.createSimple(X509SvidCachingClient.class);
    static final String FEATURE = "spiffe-client";

    @BuildStep
    FeatureBuildItem feature() {
        return new FeatureBuildItem(FEATURE);
    }

    @BuildStep(onlyIf = SpiffeClientEnabled.class)
    SyntheticBeanBuildItem createSpiffeClient(ServiceRegistrar serviceRegistrar) {
        serviceRegistrar
                .forService(SpiffeClient.class)
                .atPhase(Phase.INFRASTRUCTURE)
                .require(Vertx.class)
                .require(SpiffeClientConfig.class)
                .onStart((ctx, vertx, config) -> {
                    SpiffeClientImpl spiffeClient = new SpiffeClientImpl(config, vertx);
                    ctx.onStop(spiffeClient::close);
                    return spiffeClient;
                });
        return SyntheticBeanBuildItem.configure(SpiffeClient.class)
                .types(JwtSvidClient.class, X509SvidClient.class)
                .serviceValue(SpiffeClient.class)
                .scope(Singleton.class)
                .unremovable()
                .setRuntimeInit()
                .done();
    }

    /**
     * Creates the {@link X509SvidCachingClient} bean when it is injected like this:
     *
     * <code>
     *  &#064;Inject
     *  X509SvidCachingClient x509SvidCachingClient;
     * </code>
     *
     * A service fetches the X.509-SVID when the application starts whether or not something uses it, so an application
     * that does not inject the bean must not have the service.
     */
    @BuildStep(onlyIf = SpiffeClientEnabled.class)
    ServiceStartBuildItem produceX509SvidCachingClient(BeanDiscoveryFinishedBuildItem beans,
            ServiceRegistrar serviceRegistrar, BuildProducer<SyntheticBeanBuildItem> syntheticBeanProducer) {
        if (!isX509SvidCachingClientInjected(beans)) {
            // the refresh interval of a client that the application does not have is a configuration mistake
            serviceRegistrar
                    .forService("io.quarkus.spiffe.client.x509-svid-refresh-interval-check")
                    .atPhase(Phase.INFRASTRUCTURE)
                    .require(SpiffeClientConfig.class)
                    .onStart((ctx, config) -> X509SvidCachingClientImpl.failIfRefreshIntervalIsSet(config.x509Svid()));
            return null;
        }
        serviceRegistrar
                .forService(X509SvidCachingClient.class)
                .atPhase(Phase.INFRASTRUCTURE)
                .require(Vertx.class)
                .require(SpiffeClientConfig.class)
                .require(SpiffeClient.class)
                .onStart((ctx, vertx, config, spiffeClient) -> X509SvidCachingClientImpl.create(ctx, vertx, config,
                        spiffeClient));
        // The wait for the first X.509-SVID is a separate service. A service that starts asynchronously cannot provide
        // the value of a bean, so the service above creates the client at once, and this one delays the startup event,
        // and with it the application beans, until the first fetch is over.
        serviceRegistrar
                .forService("io.quarkus.spiffe.client.x509-svid-first-fetch")
                .atPhase(Phase.INFRASTRUCTURE)
                .require(X509SvidCachingClient.class)
                .before("io.quarkus.arc.startup-event")
                .onStartAsync((ctx, client) -> X509SvidCachingClientImpl.awaitFirstFetch(ctx, client));
        syntheticBeanProducer.produce(SyntheticBeanBuildItem
                // only this type, so the injection of X509SvidClient is not ambiguous
                .configure(X509SvidCachingClient.class)
                .serviceValue(X509SvidCachingClient.class)
                .scope(Singleton.class)
                .setRuntimeInit()
                .done());
        // the HTTP server opens its sockets after the services of the steps that produce this build item
        return new ServiceStartBuildItem(FEATURE);
    }

    private static boolean isX509SvidCachingClientInjected(BeanDiscoveryFinishedBuildItem beans) {
        for (InjectionPointInfo injectionPoint : beans.getInjectionPoints()) {
            if (X509_SVID_CACHING_CLIENT_NAME.equals(injectionPoint.getRequiredType().name())) {
                return true;
            }
        }
        return false;
    }

    static final class SpiffeClientEnabled implements BooleanSupplier {

        private final boolean enabled;

        SpiffeClientEnabled(SpiffeClientBuildTimeConfig config) {
            this.enabled = config.enabled();
        }

        @Override
        public boolean getAsBoolean() {
            return enabled;
        }
    }
}
