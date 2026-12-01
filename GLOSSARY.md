# Floci

Floci is a local AWS emulator. This glossary covers the terms Floci uses where its own model needs a precise name beyond the AWS API vocabulary.

## EC2 security group quotas

**Rule quota**:
The maximum number of rules a security group may hold in one **Rule bucket**, the AWS quota "Inbound or outbound rules per security group" (`L-0EA8095F`).
_Avoid_: rule limit, max rules

**Rule bucket**:
One of the four independent counts the **Rule quota** applies to: inbound IPv4, inbound IPv6, outbound IPv4, outbound IPv6.
_Avoid_: rule category, rule slot

**Rule cost**:
How much one rule source adds to a **Rule bucket**: 1 for a CIDR, 1 in each family for a security group reference, the `MaxEntries` of a customer-managed prefix list, the **Prefix list weight** of an AWS-managed prefix list.
_Avoid_: rule size, rule count (for a single source)

**Prefix list weight**:
The fixed **Rule cost** AWS publishes for an AWS-managed prefix list, independent of how many entries the list holds and never exposed through the EC2 API.
_Avoid_: max entries (for AWS-managed lists), prefix list size
