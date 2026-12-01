package io.floci.aws.services.ec2;

import com.fasterxml.jackson.core.type.TypeReference;
import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.ec2.model.IpPermission;
import io.floci.aws.services.ec2.model.IpRange;
import io.floci.aws.services.ec2.model.Ipv6Range;
import io.floci.aws.services.ec2.model.ManagedPrefixList;
import io.floci.aws.services.ec2.model.PrefixListEntry;
import io.floci.aws.services.ec2.model.PrefixListId;
import io.floci.aws.services.ec2.model.SecurityGroup;
import io.floci.aws.services.ec2.model.UserIdGroupPair;
import io.floci.aws.services.ec2.portforward.Ec2PortForwardManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class Ec2SecurityGroupRuleQuotaTest {
    private static final String REGION = "us-east-1";
    private static final java.util.concurrent.atomic.AtomicInteger GROUPS = new java.util.concurrent.atomic.AtomicInteger();
    private static final String CODE = "RulesPerSecurityGroupLimitExceeded";

    @Test
    void refusesIpv4CidrBeyondQuotaAndStoresNothing() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(60)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());
        assertEquals(400, failure.getHttpStatus());
        assertEquals("The maximum number of rules per security group has been reached.", failure.getMessage());
        assertEquals(60, inboundRuleCount(service, id));
        assertEquals(60, service.describeSecurityGroupRules(REGION, List.of(id), List.of()).stream()
                .filter(r -> !r.isEgress()).count());
    }

    @Test
    void refusedRequestStoresNothingFromAnyPermission() {
        Ec2Service service = service(5, true);
        String id = group(service);
        List<IpPermission> request = List.of(cidrs(1), cidrs(5, 100));
        assertThrows(AwsException.class, () -> service.authorizeSecurityGroupIngress(REGION, id, request));
        assertEquals(0, inboundRuleCount(service, id));
    }

    @Test
    void dryRunBeyondQuotaReportsDryRunOperation() {
        Ec2Service service = service(2, true);
        String id = group(service);
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(3)), true));
        assertEquals("DryRunOperation", failure.getErrorCode());
    }

    @Test
    void unknownPrefixListIsReportedBeforeQuota() {
        Ec2Service service = service(2, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(2)));
        IpPermission perm = new IpPermission();
        perm.setIpProtocol("tcp");
        perm.setPrefixListIds(List.of(new PrefixListId("pl-00000000000000000", null)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(perm)));
        assertEquals("InvalidPrefixListID.NotFound", failure.getErrorCode());
    }

    @Test
    void flagOffAllowsMoreRulesThanQuota() {
        Ec2Service service = service(60, false);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(61)));
        assertEquals(61, inboundRuleCount(service, id));
    }

    @Test
    void configuredQuotaIsHonoured() {
        Ec2Service service = service(5, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(5)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void acceptsSixtyCidrsInOnePermission() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(60)));
        assertEquals(60, inboundRuleCount(service, id));
    }

    @Test
    void ipv6AndIpv4AreSeparateBuckets() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(60)));
        service.authorizeSecurityGroupIngress(REGION, id, List.of(ipv6(1)));
        assertEquals(61, inboundRuleCount(service, id));
    }

    @Test
    void ingressAndEgressAreSeparateBuckets() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(60)));
        service.authorizeSecurityGroupEgress(REGION, id, List.of(cidrs(1)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void securityGroupReferenceCostsOneInEachFamily() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(ipv6(60)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(reference("sg-0123456789abcdef0"))));
        assertEquals(CODE, failure.getErrorCode());
        assertEquals(60, inboundRuleCount(service, id));
    }

    @Test
    void defaultEgressRuleCountsTowardEgressQuota() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupEgress(REGION, id, List.of(cidrs(59)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupEgress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void permissionWithNoSourceCostsOneIpv4() {
        Ec2Service service = service(2, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(2)));
        IpPermission none = new IpPermission();
        none.setIpProtocol("tcp");
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(none)));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void groupAlreadyOverQuotaRefusesFurtherAddsToThatBucketOnly() {
        EmulatorConfig config = config(60, false);
        Ec2Service on = service(config);
        String id = group(on);
        on.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(70)));
        when(config.services().ec2().enforceSecurityGroupRuleQuotas()).thenReturn(true);

        AwsException failure = assertThrows(AwsException.class,
                () -> on.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());

        on.revokeSecurityGroupIngress(REGION, id, List.of(cidrs(1)));
        assertEquals(69, inboundRuleCount(on, id));
        on.authorizeSecurityGroupIngress(REGION, id, List.of(ipv6(1)));
        on.authorizeSecurityGroupEgress(REGION, id, List.of(cidrs(1, 100)));
    }

    private static final String S3 = "pl-63a5400a";
    private static final String CLOUDFRONT = "pl-3b927c52";

    @Test
    void s3ListCostsOneIpv4() {
        Ec2Service service = service(60, true);
        String ok = group(service);
        service.authorizeSecurityGroupIngress(REGION, ok, List.of(cidrs(59)));
        service.authorizeSecurityGroupIngress(REGION, ok, List.of(list(S3)));
        assertEquals(60, ruleCount(service, ok));

        String full = group(service);
        service.authorizeSecurityGroupIngress(REGION, full, List.of(cidrs(60)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, full, List.of(list(S3))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void cloudFrontListCostsItsWeightOf55() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(5)));
        service.authorizeSecurityGroupIngress(REGION, id, List.of(list(CLOUDFRONT)));
        AwsException further = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, further.getErrorCode());

        String tooFull = group(service);
        service.authorizeSecurityGroupIngress(REGION, tooFull, List.of(cidrs(6)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, tooFull, List.of(list(CLOUDFRONT))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void customerListCostsItsMaxEntriesNotItsEntryCount() {
        Ec2Service service = service(60, true);
        String id = group(service);
        String list = service.createManagedPrefixList(REGION, "big", "IPv4", 61,
                List.of(new PrefixListEntry("192.0.2.0/24", null)), List.of()).getPrefixListId();
        assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(list(list))));
        assertEquals(0, ruleCount(service, id));
    }

    @Test
    void customerIpv6ListCountsInIpv6Only() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(60)));
        String list = service.createManagedPrefixList(REGION, "v6", "IPv6", 60, List.of(), List.of())
                .getPrefixListId();
        service.authorizeSecurityGroupIngress(REGION, id, List.of(list(list)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(ipv6(1))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void s3ListOnEgressCountsDefaultEgressRule() {
        Ec2Service service = service(60, true);
        String id = group(service);
        service.authorizeSecurityGroupEgress(REGION, id, List.of(cidrs(59)));
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupEgress(REGION, id, List.of(list(S3))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void storedReferenceToDeletedListCostsOneIpv4() {
        Ec2Service service = service(60, true);
        String id = group(service);
        String list = service.createManagedPrefixList(REGION, "gone", "IPv4", 1, List.of(), List.of())
                .getPrefixListId();
        service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(59)));
        service.authorizeSecurityGroupIngress(REGION, id, List.of(list(list)));
        service.deleteManagedPrefixList(REGION, list);
        AwsException failure = assertThrows(AwsException.class,
                () -> service.authorizeSecurityGroupIngress(REGION, id, List.of(cidrs(1, 100))));
        assertEquals(CODE, failure.getErrorCode());
    }

    @Test
    void catalogListCostsItsWeightOrItsCidrCount(@TempDir Path temp) throws IOException {
        Path catalog = temp.resolve("prefix-lists.json");
        Files.writeString(catalog, """
                {"us-east-1": [
                  {"prefixListId": "pl-0123456789abcdef0", "prefixListName": "explicit",
                   "cidrs": ["192.0.2.0/24"], "weight": 20},
                  {"prefixListId": "pl-0123456789abcdef1", "prefixListName": "implicit",
                   "cidrs": ["198.51.100.0/24", "203.0.113.0/24", "203.0.114.0/24"]}]}
                """);
        EmulatorConfig config = config(60, true);
        when(config.services().ec2().enabled()).thenReturn(true);
        when(config.services().ec2().managedPrefixListCatalogPath()).thenReturn(Optional.of(catalog.toString()));
        Ec2Service service = service(config);

        String twenty = group(service);
        service.authorizeSecurityGroupIngress(REGION, twenty, List.of(cidrs(41)));
        assertThrows(AwsException.class, () -> service.authorizeSecurityGroupIngress(REGION, twenty,
                List.of(list("pl-0123456789abcdef0"))));
        String forty = group(service);
        service.authorizeSecurityGroupIngress(REGION, forty, List.of(cidrs(40)));
        service.authorizeSecurityGroupIngress(REGION, forty, List.of(list("pl-0123456789abcdef0")));

        String three = group(service);
        service.authorizeSecurityGroupIngress(REGION, three, List.of(cidrs(58)));
        assertThrows(AwsException.class, () -> service.authorizeSecurityGroupIngress(REGION, three,
                List.of(list("pl-0123456789abcdef1"))));
        String fits = group(service);
        service.authorizeSecurityGroupIngress(REGION, fits, List.of(cidrs(57)));
        service.authorizeSecurityGroupIngress(REGION, fits, List.of(list("pl-0123456789abcdef1")));
    }

    @Test
    void flagOffAllowsCustomerListOverQuota() {
        Ec2Service service = service(60, false);
        String id = group(service);
        String list = service.createManagedPrefixList(REGION, "big", "IPv4", 100, List.of(), List.of())
                .getPrefixListId();
        service.authorizeSecurityGroupIngress(REGION, id, List.of(list(list)));
        assertEquals(1, ruleCount(service, id));
    }

    // ---- helpers ----

    private static int ruleCount(Ec2Service service, String id) {
        return (int) service.describeSecurityGroupRules(REGION, List.of(id), List.of()).stream()
                .filter(r -> !r.isEgress()).count();
    }

    private static IpPermission list(String listId) {
        IpPermission perm = new IpPermission();
        perm.setIpProtocol("tcp");
        perm.setFromPort(22);
        perm.setToPort(22);
        perm.setPrefixListIds(List.of(new PrefixListId(listId, null)));
        return perm;
    }

    private static String group(Ec2Service service) {
        return service.createSecurityGroup(REGION, "g" + GROUPS.incrementAndGet(), "d", null).getGroupId();
    }

    private static int inboundRuleCount(Ec2Service service, String id) {
        SecurityGroup sg = service.describeSecurityGroups(REGION, List.of(id), List.of(), Map.of()).get(0);
        return sg.getIpPermissions().stream().mapToInt(p ->
                p.getIpRanges().size() + p.getIpv6Ranges().size() + p.getUserIdGroupPairs().size()).sum();
    }

    private static IpPermission cidrs(int count) {
        return cidrs(count, 0);
    }

    private static IpPermission cidrs(int count, int offset) {
        IpPermission perm = new IpPermission();
        perm.setIpProtocol("tcp");
        perm.setFromPort(22);
        perm.setToPort(22);
        List<IpRange> ranges = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            ranges.add(new IpRange("10.0." + (offset + i) + ".0/24"));
        }
        perm.setIpRanges(ranges);
        return perm;
    }

    private static IpPermission ipv6(int count) {
        IpPermission perm = new IpPermission();
        perm.setIpProtocol("tcp");
        perm.setFromPort(22);
        perm.setToPort(22);
        List<Ipv6Range> ranges = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            ranges.add(new Ipv6Range("2001:db8:" + Integer.toHexString(i) + "::/48"));
        }
        perm.setIpv6Ranges(ranges);
        return perm;
    }

    private static IpPermission reference(String groupId) {
        IpPermission perm = new IpPermission();
        perm.setIpProtocol("tcp");
        perm.setFromPort(22);
        perm.setToPort(22);
        UserIdGroupPair pair = new UserIdGroupPair();
        pair.setGroupId(groupId);
        perm.setUserIdGroupPairs(List.of(pair));
        return perm;
    }

    private static Ec2Service service(int quota, boolean enabled) {
        return service(config(quota, enabled));
    }

    private static EmulatorConfig config(int quota, boolean enabled) {
        EmulatorConfig config = mock(EmulatorConfig.class, RETURNS_DEEP_STUBS);
        when(config.defaultAccountId()).thenReturn("000000000000");
        when(config.services().ec2().mock()).thenReturn(true);
        when(config.services().ec2().enforceSecurityGroupRuleQuotas()).thenReturn(enabled);
        when(config.services().ec2().mockPublicAddresses())
                .thenReturn(EmulatorConfig.Ec2ServiceConfig.MockPublicAddresses.NONE);
        when(config.services().ec2().mockPublicAddress()).thenReturn(Optional.empty());
        when(config.services().servicequotas().rulesPerSecurityGroup()).thenReturn(quota);
        return config;
    }

    private static Ec2Service service(EmulatorConfig config) {
        return new Ec2Service(config, mock(Ec2ContainerManager.class), mock(Ec2PortForwardManager.class),
                mock(AmiImageResolver.class), mock(Ec2ImageCatalog.class), new Ec2InstanceTypeCatalog(),
                new MemoryFactory());
    }

    private static final class MemoryFactory extends StorageFactory {
        private MemoryFactory() { super(null, null); }

        @Override
        public <V> AccountAwareStorageBackend<V> create(String service, String file,
                                                        TypeReference<Map<String, V>> type) {
            return AccountAwareStorageBackend.inMemory("000000000000");
        }
    }
}
