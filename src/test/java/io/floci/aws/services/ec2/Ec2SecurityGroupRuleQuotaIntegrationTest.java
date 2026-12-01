package io.floci.aws.services.ec2;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.ServicesOffSettingsProfile;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.ec2.model.Ec2Exception;
import software.amazon.awssdk.services.ec2.model.IpPermission;
import software.amazon.awssdk.services.ec2.model.IpRange;
import software.amazon.awssdk.services.ec2.model.ManagedPrefixList;

import java.net.URI;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@QuarkusTest
@TestProfile(ServicesOffSettingsProfile.class)
class Ec2SecurityGroupRuleQuotaIntegrationTest {

    private static final String ACCOUNT = "687432109876";
    private static final String QUOTA_CODE = "RulesPerSecurityGroupLimitExceeded";

    @TestHTTPResource("/")
    URI endpoint;

    private static IpPermission tcpPort(int port) {
        return IpPermission.builder().ipProtocol("tcp").fromPort(port).toPort(port)
                .ipRanges(IpRange.builder().cidrIp("10.0.0.0/8").build()).build();
    }

    private static String createGroup(Ec2Client ec2) {
        return ec2.createSecurityGroup(r -> r
                .groupName("quota-" + UUID.randomUUID()).description("quota test")).groupId();
    }

    @Test
    void ingressPastTheQuotaIsRefusedWithTheQuotaErrorCode() {
        try (Ec2Client ec2 = AwsTestClients.create(Ec2Client.builder(), ACCOUNT, Region.US_EAST_1, endpoint)) {
            String group = createGroup(ec2);
            for (int port = 1000; port < 1005; port++) {
                int p = port;
                ec2.authorizeSecurityGroupIngress(r -> r.groupId(group).ipPermissions(tcpPort(p)));
            }
            Ec2Exception e = assertThrows(Ec2Exception.class, () ->
                    ec2.authorizeSecurityGroupIngress(r -> r.groupId(group).ipPermissions(tcpPort(2000))));
            assertEquals(QUOTA_CODE, e.awsErrorDetails().errorCode());
        }
    }

    @Test
    void egressPastTheQuotaIsRefusedWithTheQuotaErrorCode() {
        try (Ec2Client ec2 = AwsTestClients.create(Ec2Client.builder(), ACCOUNT, Region.US_EAST_1, endpoint)) {
            String group = createGroup(ec2);
            // a new group already holds its default allow-all egress rule: 1 of the 5
            for (int port = 1000; port < 1004; port++) {
                int p = port;
                ec2.authorizeSecurityGroupEgress(r -> r.groupId(group).ipPermissions(tcpPort(p)));
            }
            Ec2Exception e = assertThrows(Ec2Exception.class, () ->
                    ec2.authorizeSecurityGroupEgress(r -> r.groupId(group).ipPermissions(tcpPort(2000))));
            assertEquals(QUOTA_CODE, e.awsErrorDetails().errorCode());
        }
    }

    @Test
    void awsManagedPrefixListIsDescribedWithoutMaxEntriesAndVersion() {
        try (Ec2Client ec2 = AwsTestClients.create(Ec2Client.builder(), ACCOUNT, Region.US_EAST_1, endpoint)) {
            var lists = ec2.describeManagedPrefixLists(r -> r.prefixListIds("pl-63a5400a")).prefixLists();
            assertEquals(1, lists.size());
            ManagedPrefixList list = lists.get(0);
            assertEquals("pl-63a5400a", list.prefixListId());
            assertNull(list.maxEntries());
            assertNull(list.version());
        }
    }
}
