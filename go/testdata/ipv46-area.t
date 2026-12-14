
############################################################
=TITLE=Dual stack area with v4 and v6 part and no combined border
=INPUT=
area:a2 =  { inclusive_border = interface:r1.n1, interface:r2.n3; }
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
 interface:n3 = { ip6 = 2001:db8:1:3::2; hardware = n3; }
}
service:s1 = {
 user = network:n1, network:n3;
 permit src = user; dst = network:[area:a2]; prt = tcp 80;
}
=OUTPUT=
--r1
! n1_in
access-list n1_in extended permit tcp 10.1.1.0 255.255.255.0 10.1.2.0 255.255.255.0 eq 80
access-list n1_in extended deny ip any4 any4
access-group n1_in in interface n1
--ipv6/r2
! n3_in
access-list n3_in extended permit tcp 2001:db8:1:3::/64 2001:db8:1:2::/64 eq 80
access-list n3_in extended deny ip any6 any6
access-group n3_in in interface n3
=END=

############################################################
=TITLE=V4 and v6 part of dual stack area connected by border router
=INPUT=
area:a12 =  { inclusive_border = interface:r1.n3; }
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
service:s1 = {
 user = network:[area:a12];
 permit src = user; dst = network:n3; prt = tcp 80;
}
=OUTPUT=
--r1
! n1_in
access-list n1_in extended permit tcp 10.1.1.0 255.255.255.0 10.1.3.0 255.255.255.0 eq 80
access-list n1_in extended deny ip any4 any4
access-group n1_in in interface n1
--ipv6/r1
! n2_in
access-list n2_in extended permit tcp 2001:db8:1:2::/64 2001:db8:1:3::/64 eq 80
access-list n2_in extended deny ip any6 any6
access-group n2_in in interface n2
=END=

############################################################
=TITLE=V4 and v6 part of dual stack area connected by dual stack router
=INPUT=
area:a12 =  { inclusive_border = interface:r1.n3; }
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
service:s1 = {
 user = network:[area:a12];
 permit src = user; dst = network:n3; prt = tcp 80;
}
=OUTPUT=
--r1
! n1_in
access-list n1_in extended permit tcp 10.1.1.0 255.255.255.0 10.1.3.0 255.255.255.0 eq 80
access-list n1_in extended deny ip any4 any4
access-group n1_in in interface n1
--ipv6/r1
! n2_in
access-list n2_in extended permit tcp 2001:db8:1:2::/64 2001:db8:1:3::/64 eq 80
access-list n2_in extended deny ip any6 any6
access-group n2_in in interface n2
=END=

############################################################
=TITLE=Disjoint v4 and v6 parts of dual stack area
# Dual stack area must contain at least one dual stack network
# and all networks must be connected.
=INPUT=
area:a13 =  { border = interface:r1.n1, interface:r2.n3; }
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
 interface:n3 = { ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=ERROR=
Error: Dual stack area:a13 must contain at least one common dual stack network
=END=

############################################################
=TITLE=Implicit v6 area is duplicate
=INPUT=
area:a12 = { border = interface:r2.n2; }
area:a2 =  { inclusive_border = interface:r1.n1; border = interface:r2.n2; }
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
}
=ERROR=
Error: Duplicate IPv6 area:a12 and IPv6 area:a2
=END=

############################################################
=TITLE=Implicit v4 area is duplicate
=INPUT=
area:a12 = { border = interface:r2.n2; }
area:a2 =  { inclusive_border = interface:r1.n1; border = interface:r2.n2; }
network:n1 = { ip6 = 2001:db8:1:1::/64; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
}
=ERROR=
Error: Duplicate IPv4 area:a12 and IPv4 area:a2
=END=

############################################################
=TITLE=Implicit v6 area is empty
=INPUT=
area:a1 =  { inclusive_border = interface:r1.n1; }
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64; }
network:n2 = { ip = 10.1.2.0/24; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; hardware = n2; }
}
=WARNING=
Warning: IPv6 area:a1 is empty
=END=

############################################################
=TITLE=Inconsistent definition of v6 area in loop
=INPUT=
area:a1 = { border = interface:r1.n1; }
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = {                ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.2; ip6 = 2001:db8:1:1::2; hardware = n1; }
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
}
=ERROR=
Error: Inconsistent definition of IPv6 area:a1 in loop.
 It is reached from outside via this path:
 - any:[network:n1]
 - interface:r2.n1
 - interface:r2.n2
 - interface:r1.n2
 - interface:r1.n1
=END=

############################################################
=TITLE=Overlapping v6 areas
=INPUT=
area:a1 = { inclusive_border = interface:r1.n1; }
area:a2 = { inclusive_border = interface:r2.n3; }
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64; }
network:n2 = { ip = 10.1.2.0/24; ip6 = 2001:db8:1:2::/64; }
network:n3 = {                   ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
}
router:r2 = {
 managed;
 model = ASA;
 interface:n2 = { ip = 10.1.2.2; ip6 = 2001:db8:1:2::2; hardware = n2; }
 interface:n3 = {                ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=ERROR=
Error: Overlapping IPv6 area:a1 and IPv6 area:a2
 - both areas contain any:[network:n2],
 - only 1. area contains any:[network:n3],
 - only 2. area contains any:[network:n1]
=END=

############################################################
=TITLE=IPv4 policy_distribution_point at pure IPv6 area
=INPUT=
area:a1 = { anchor = network:n2;
 router_attributes = { policy_distribution_point = host:h1; }
}
network:n1 = { ip = 10.1.1.0/24;
 host:h1 = { ip = 10.1.1.10; }
}
network:n2 = {  ip6 = 2001:db8:1:2::/64; }
router:u = {
 interface:n1;
 interface:n2;
}
=WARNING=
Warning: Ignoring IPv4 'policy_distribution_point' at IPv6 area:a1
=END=

############################################################
=TITLE=IPv6 policy_distribution_point at pure IPv4 area
=INPUT=
area:a1 = { anchor = network:n1;
 router_attributes = { policy_distribution_point = host:h6; }
}
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64;
 host:h6 = { ip6 = 2001:db8:1:2::a; }
}
router:u = {
 interface:n1;
 interface:n2;
}
=WARNING=
Warning: Ignoring IPv6 'policy_distribution_point' at IPv4 area:a1
=END=

############################################################
=TITLE=Ignore IPv6 policy_distribution_point at IPv4 part of dual stack area
=INPUT=
area:a1 = { anchor = network:n1;
 router_attributes = { policy_distribution_point = host:h6; }
}
network:n1 = { ip = 10.1.1.0/24;  ip6 = 2001:db8:1:2::/64;
 host:h6 = { ip6 = 2001:db8:1:2::a; }
}
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
}
=WARNING=NONE

############################################################
=TITLE=Ignore IPv4 policy_distribution_point at IPv6 part of dual stack area
=INPUT=
area:a1 = { anchor = network:n1;
 router_attributes = { policy_distribution_point = host:h1; }
}
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64;
 host:h1 = { ip = 10.1.1.10; }
}
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip6 = 2001:db8:1:1::1; hardware = n1; }
}
=WARNING=NONE

############################################################
=TITLE=Useless IPv4 and IPv6 policy_distribution_point
=INPUT=
area:all = { anchor = network:n2;
 router_attributes = { policy_distribution_point = host:h1; }
}
area:a1 = { border = interface:r1.n1;
 router_attributes = { policy_distribution_point = host:h1; }
}
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64;
 host:h1 = { ip6 = 2001:db8:1:1::10; }
}
network:n2 = { ip6 = 2001:db8:1:2::/64; }
router:r1 = {
 managed;
 model = ASA;
 policy_distribution_point = host:h1;
 interface:n1 = { ip = 10.1.1.1; ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
}
service:s1 = {
 user = interface:r1.n1;
 permit src = host:h1; dst = user; prt = tcp 22;
}
=WARNING=
Warning: Useless 'policy_distribution_point' at IPv6 area:a1,
 it was already inherited from router_attributes of area:all
Warning: Useless 'policy_distribution_point' at IPv6 router:r1,
 it was already inherited from router_attributes of area:all
=END=

############################################################
=TITLE=Use combined46 area in automatic group
=INPUT=
area:a23 = { inclusive_border = interface:r1.n1; }
network:n1 = {
 ip = 10.1.1.0/24;
 ip6 = 2001:db8:1:1::/64;
}
network:n2 = {
 ip = 10.1.2.0/24;
 ip6 = 2001:db8:1:2::/64;
}
network:n3 = {
 ip = 10.1.3.0/24;
 ip6 = 2001:db8:1:3::/64;
}
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; ip6 = 2001:db8:1:1::1; hardware = n1; }
 interface:n2 = { ip = 10.1.2.1; ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
service:s1 = {
 user = network:n1;
 permit src = user; dst = network:[area:a23]; prt = tcp 80;
}
=OUTPUT=
--r1
! n1_in
access-list n1_in extended permit tcp 10.1.1.0 255.255.255.0 10.1.2.0 255.255.254.0 eq 80
access-list n1_in extended deny ip any4 any4
access-group n1_in in interface n1
--ipv6/r1
! n1_in
access-list n1_in extended permit tcp 2001:db8:1:1::/64 2001:db8:1:2::/63 eq 80
access-list n1_in extended deny ip any6 any6
access-group n1_in in interface n1
=END=

############################################################
=TITLE=Network inherits different owner from v4 supernet and v6 area
=INPUT=
owner:o1 = { admins = a1@b.c; }
owner:o2 = { admins = a1@b.c; }
area:a1 = { border = interface:r1.n1; owner = o1; }
network:sup = { ip = 10.1.0.0/16; owner = o2; }
network:n1 = { ip = 10.1.1.0/24; ip6 = 2001:db8:1:1::/64; }
router:u1 = {
 interface:sup;
 interface:n1;
}
router:r1 = {
 managed;
 model = IOS;
 interface:n1 = { ip6 = 2001:db8:1:1::1; hardware = n1; }
}
=ERROR=
Error: Dual stack network:n1 inherits different IPv4 owner:o2 and IPv6 owner:o1
=END=

############################################################
=TITLE=Network inherits different owner from v4 and v6 area
=INPUT=
owner:o1 = { admins = a1@example.com; }
owner:o2 = { admins = a2@example.com; }
area:a1 = {
 inclusive_border = interface:r1.n1;
 owner = o1;
}
area:a2 = {
 inclusive_border = interface:r1.n2;
 owner = o2;
}
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=ERROR=
Error: Dual stack network:n3 inherits different IPv4 owner:o1 and IPv6 owner:o2
=END=

############################################################
=TITLE=Router inherits different owner from v4 and v6 area
=INPUT=
owner:o1 = { admins = a1@example.com; }
owner:o2 = { admins = a2@example.com; }
area:a1 = {
 inclusive_border = interface:r1.n1;
 router_attributes = { owner = o1; }
}
area:a2 = {
 inclusive_border = interface:r1.n2;
 router_attributes = { owner = o2; }
}
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=ERROR=
Error: Dual stack router:r1 inherits different "owner": IPv4 owner:o1 and IPv6 owner:o2
=END=

############################################################
=TITLE=Router inherits different policy_distribution_point from v4 and v6 area
=INPUT=
area:a1 = {
 inclusive_border = interface:r1.n1;
 router_attributes = { policy_distribution_point = host:h6; }
}
area:a2 = {
 inclusive_border = interface:r1.n2;
 router_attributes = { policy_distribution_point = host:h4; }
}
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64;
 host:h4 = { ip = 10.1.3.10; }
 host:h6 = { ip6 = 2001:db8:1:3::a; }
}
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=ERROR=
Error: Dual stack router:r1 inherits different "policy_distribution_point": IPv4 host:h4 and IPv6 host:h6
=END=

############################################################
=TITLE=Router inherits different general_permit from v4 and v6 area
# IPv4 part of router:r1 inherits general_permit from area:a1
# because a1 < a2 for IPv4.
# a1: n3, r1, a2: n1, n3, r1
# IPv6 part of router:r1 inherits general_permit from area:a2
# because a2 < a1 for IPv6.
# a1: n2, n3, r1, a2: n3, r1
# Protocol 'icmpv6 128' of area:a1 is ignored at IPv6 part and
# protocol 'icmp' of area:a2 is ignored at IPv4 part of router:r1.
=INPUT=
area:a1 = {
 inclusive_border = interface:r1.n1;
 router_attributes = { general_permit = icmp 8, icmpv6 128; }
}
area:a2 = {
 inclusive_border = interface:r1.n2;
 router_attributes = { general_permit = icmp, icmpv6; }
}
network:n1 = { ip = 10.1.1.0/24; }
network:n2 = { ip6 = 2001:db8:1:2::/64; }
network:n3 = { ip = 10.1.3.0/24; ip6 = 2001:db8:1:3::/64; }
router:r1 = {
 managed;
 model = ASA;
 interface:n1 = { ip = 10.1.1.1; hardware = n1; }
 interface:n2 = { ip6 = 2001:db8:1:2::1; hardware = n2; }
 interface:n3 = { ip = 10.1.3.1; ip6 = 2001:db8:1:3::1; hardware = n3; }
}
=OUTPUT=
--r1
! n1_in
access-list n1_in extended permit icmp any4 any4 8
access-list n1_in extended deny ip any4 any4
access-group n1_in in interface n1
--ipv6/r1
! n2_in
access-list n2_in extended permit icmp6 any6 any6
access-list n2_in extended deny ip any6 any6
access-group n2_in in interface n2
=END=
