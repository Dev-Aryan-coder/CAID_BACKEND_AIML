package com.example.CAID.config;

import com.example.CAID.entity.*;
import com.example.CAID.repository.*;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final EntityAliasRepository aliasRepo;
    private final AssetRegistryRepository assetRepo;
    private final KnownChangeRepository changeRepo;
    private final PitfallRegistryRepository pitfallRepo;

    @Override
    public void run(String... args) {
        if (aliasRepo.count() == 0) {
            aliasRepo.saveAll(List.of(
                EntityAlias.builder().rawActor("john.doe").sourceSystem("identity").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("john@company.com").sourceSystem("identity").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("john-admin").sourceSystem("cloud_iam").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("CORP\\jdoe").sourceSystem("endpoint").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("db_svc_jdoe").sourceSystem("database").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("john.doe").sourceSystem("network").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),
                EntityAlias.builder().rawActor("john-admin").sourceSystem("network").resolvedEntityId("ENT-EMP-042").displayName("John Doe").role("Cloud Platform Engineer").department("Engineering").build(),

                EntityAlias.builder().rawActor("sarah.chen").sourceSystem("identity").resolvedEntityId("ENT-EMP-019").displayName("Sarah Chen").role("Principal SRE").department("Infrastructure").build(),
                EntityAlias.builder().rawActor("sarah@company.com").sourceSystem("identity").resolvedEntityId("ENT-EMP-019").displayName("Sarah Chen").role("Principal SRE").department("Infrastructure").build(),
                EntityAlias.builder().rawActor("sarah-sre").sourceSystem("cloud_iam").resolvedEntityId("ENT-EMP-019").displayName("Sarah Chen").role("Principal SRE").department("Infrastructure").build(),

                EntityAlias.builder().rawActor("svc-ci-deploy").sourceSystem("network").resolvedEntityId("ENT-SVC-007").displayName("CI/CD Deploy Bot").role("Service Account").department("DevOps").build(),
                EntityAlias.builder().rawActor("db_migrator").sourceSystem("database").resolvedEntityId("ENT-SVC-007").displayName("CI/CD Deploy Bot").role("Service Account").department("DevOps").build(),

                EntityAlias.builder().rawActor("alex.rivera").sourceSystem("identity").resolvedEntityId("ENT-EMP-088").displayName("Alex Rivera").role("Finance Analyst").department("Finance").build(),
                EntityAlias.builder().rawActor("alex@company.com").sourceSystem("endpoint").resolvedEntityId("ENT-EMP-088").displayName("Alex Rivera").role("Finance Analyst").department("Finance").build(),
                EntityAlias.builder().rawActor("alex.rivera").sourceSystem("network").resolvedEntityId("ENT-EMP-088").displayName("Alex Rivera").role("Finance Analyst").department("Finance").build()
            ));
        }

        if (assetRepo.count() == 0) {
            assetRepo.saveAll(List.of(
                AssetRegistry.builder().assetId("AST-IDP-OKTA").hostname("idp.company.com").assetType("identity_provider").criticality(0.90).crownJewel(false).adjacentAssetsJson("[\"AST-AWS-PROD-IAM\",\"AST-VPN-GW-01\",\"AST-WKSTN-042\"]").build(),
                AssetRegistry.builder().assetId("AST-VPN-GW-01").hostname("vpn-gw-01.company.com").assetType("network_gateway").criticality(0.70).crownJewel(false).adjacentAssetsJson("[\"AST-SRV-APP-02\",\"AST-SRV-DEV-01\",\"AST-IDP-OKTA\"]").build(),
                AssetRegistry.builder().assetId("AST-WKSTN-042").hostname("wkstn-jdoe-042.corp").assetType("endpoint").criticality(0.50).crownJewel(false).adjacentAssetsJson("[\"AST-SRV-DEV-01\",\"AST-SRV-APP-02\",\"AST-AWS-PROD-IAM\"]").build(),
                AssetRegistry.builder().assetId("AST-SRV-DEV-01").hostname("srv-dev-01.internal").assetType("server").criticality(0.40).crownJewel(false).adjacentAssetsJson("[\"AST-WKSTN-042\",\"AST-VPN-GW-01\"]").build(),
                AssetRegistry.builder().assetId("AST-AWS-PROD-IAM").hostname("aws-prod-iam").assetType("cloud_iam").criticality(0.95).crownJewel(true).adjacentAssetsJson("[\"AST-SRV-APP-02\",\"AST-DB-CUST-01\",\"AST-S3-FINANCE\"]").build(),
                AssetRegistry.builder().assetId("AST-SRV-APP-02").hostname("srv-app-02.internal").assetType("server").criticality(0.80).crownJewel(false).adjacentAssetsJson("[\"AST-DB-CUST-01\",\"AST-AWS-PROD-IAM\",\"AST-NET-EGRESS\"]").build(),
                AssetRegistry.builder().assetId("AST-DB-CUST-01").hostname("db-cust-prod-01.internal").assetType("database").criticality(1.00).crownJewel(true).adjacentAssetsJson("[\"AST-SRV-APP-02\",\"AST-NET-EGRESS\"]").build(),
                AssetRegistry.builder().assetId("AST-S3-FINANCE").hostname("s3-finance-vault").assetType("cloud_storage").criticality(1.00).crownJewel(true).adjacentAssetsJson("[\"AST-AWS-PROD-IAM\",\"AST-NET-EGRESS\"]").build(),
                AssetRegistry.builder().assetId("AST-NET-EGRESS").hostname("fw-egress-01.edge").assetType("network_edge").criticality(0.85).crownJewel(false).adjacentAssetsJson("[\"AST-SRV-APP-02\",\"AST-DB-CUST-01\"]").build()
            ));
        }

        if (changeRepo.count() == 0) {
            changeRepo.save(KnownChange.builder()
                .changeId("CHG-2026-881")
                .entityOrAsset("ENT-SVC-007")
                .windowStart(Instant.parse("2026-12-20T08:00:00Z"))
                .windowEnd(Instant.parse("2026-12-20T12:00:00Z"))
                .changeType("CI/CD Schema Migration")
                .approvedBy("cab-release-bot")
                .notes("Approved Sunday morning production schema migration")
                .build());
        }

        if (pitfallRepo.count() == 0) {
            pitfallRepo.save(PitfallRegistry.builder()
                .pitfallId("PIT-001")
                .patternSignature("new_city_login_no_escalation")
                .entityOrIp("ENT-EMP-019")
                .reason("Sarah Chen (Principal SRE) travels weekly; isolated new-city login without privilege change is benign.")
                .createdBy("soc-lead")
                .createdAt(Instant.now())
                .build());
        }
    }
}
