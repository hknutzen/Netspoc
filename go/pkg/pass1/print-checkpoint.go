package pass1

import (
	"cmp"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type chkpConfig struct {
	TargetPolicy  map[string]*chkpPolicy
	TargetRules   map[string][]*chkpRule
	Networks      []*chkpNetwork
	Hosts         []*chkpHost
	Groups        []*chkpGroup
	TCP           []*chkpTCPUDP
	UDP           []*chkpTCPUDP
	ICMP          []*chkpICMP
	ICMP6         []*chkpICMP
	SvOther       []*chkpSvOther
	GatewayRoutes map[string][]*chkpRoute
}

type chkpPolicy struct {
	Name    string
	Layer   string
	Comment string `json:",omitempty"`
}

// Default value of attribute 'enabled' is true.
// But zero value of bool is false in Go.
// Hence we store the inverted value in attribute 'disabled'.
type invertedBool bool

type chkpRule struct {
	Name              string       `json:"name"`
	Layer             string       `json:"layer,omitempty"`
	Comments          string       `json:"comments,omitempty"`
	Action            chkpName     `json:"action"`
	Source            []chkpName   `json:"source"`
	Destination       []chkpName   `json:"destination"`
	Service           []chkpName   `json:"service"`
	Disabled          invertedBool `json:"enabled,omitempty"`
	SourceNegate      bool         `json:"source-negate,omitempty"`
	DestinationNegate bool         `json:"destination-negate,omitempty"`
	ServiceNegate     bool         `json:"service-negate,omitempty"`
	Track             *chkpTrack   `json:"track,omitempty"`
	InstallOn         []chkpName   `json:"install-on"`
	Position          interface{}  `json:"position,omitempty"`
	Append            bool         `json:"append,omitempty"` // From raw file.
	needed            bool
}
type chkpName string

type chkpTrack struct {
	Accounting            bool     `json:"accounting,omitempty"`
	Alert                 string   `json:"alert,omitempty"`
	EnableFirewallSession bool     `json:"enable-firewall-session,omitempty"`
	PerConnection         bool     `json:"per-connection,omitempty"`
	PerSession            bool     `json:"per-session,omitempty"`
	Type                  chkpName `json:"type,omitempty"`
}

type chkpObject struct {
	Name      string `json:"name"`
	Comments  string `json:"comments,omitempty"`
	ReadOnly  bool   `json:"read-only,omitempty"`
	needed    bool
	deletable bool
}

type chkpNetwork struct {
	chkpObject
	Subnet4     string `json:"subnet4,omitempty"`
	Subnet6     string `json:"subnet6,omitempty"`
	MaskLength4 int    `json:"mask-length4,omitempty"`
	MaskLength6 int    `json:"mask-length6,omitempty"`
}

type chkpHost struct {
	chkpObject
	IPv4Address string `json:"ipv4-address,omitempty"`
	IPv6Address string `json:"ipv6-address,omitempty"`
}

type chkpGroup struct {
	chkpObject
	Members []chkpName `json:"members"`
}

type chkpTCPUDP struct {
	chkpObject
	Port       string `json:"port"`
	SourcePort string `json:"source-port,omitempty"`
	proto      string
}

type chkpICMP struct {
	chkpObject
	IcmpType *int `json:"icmp-type"`
	IcmpCode *int `json:"icmp-code,omitempty"`
	proto    string
}

type chkpSvOther struct {
	chkpObject
	IpProtocol int    `json:"ip-protocol"`
	Match      string `json:"match,omitempty"`
}

type chkpRoute struct {
	Address    string        `json:"address"`
	MaskLength int           `json:"mask-length"`
	Type       string        `json:"type"`
	NextHop    []chkpGateway `json:"next-hop"`
}

type chkpGateway struct {
	Gateway string `json:"gateway"`
}

func collectCheckpointRoutes(vrfMembers []*router, config *chkpConfig) {
	m := make(map[string][]*chkpRoute)
	for _, r := range vrfMembers {
		var routes []*chkpRoute
		for _, intf := range r.interfaces {
			if intf.routing != nil {
				continue
			}
			for natNet, hopList := range intf.routes {
				if natNet.hidden {
					continue
				}

				// This is unambiguous, because only a single static
				// route is allowed for each network.
				hop := hopList[0]
				r := &chkpRoute{
					Address:    natNet.ipp.Addr().String(),
					MaskLength: natNet.ipp.Bits(),
					Type:       "gateway",
					NextHop:    []chkpGateway{{hop.ip.String()}},
				}
				routes = append(routes, r)
			}
		}
		slices.SortFunc(routes, func(a, b *chkpRoute) int {
			if ret := cmp.Compare(a.Address, b.Address); ret != 0 {
				return ret
			}
			return cmp.Compare(a.MaskLength, b.MaskLength)
		})
		m[r.vrf] = routes
	}
	config.GatewayRoutes = m
}

func (c *spoc) collectCheckpointACLs(vrfMembers []*router, config *chkpConfig) {
	hosts := make(map[string]*chkpHost)
	networks := make(map[string]*chkpNetwork)
	tcpudp := make(map[string]*chkpTCPUDP)
	icmp := make(map[*proto]*chkpICMP)
	svOther := make(map[string]*chkpSvOther)
	config.TargetRules = make(map[string][]*chkpRule)
	config.TargetPolicy = make(map[string]*chkpPolicy)
	for _, r := range vrfMembers {
		config.TargetPolicy[r.vrf] = &chkpPolicy{
			Name:  r.vrf,
			Layer: "Network",
		}
		var targetRules []*chkpRule
		rules := make(map[string]*chkpRule)
		for _, hw := range r.hardware {

			// Ignore if all logical interfaces are loopback interfaces.
			if hw.loopback {
				continue
			}

			for _, rule := range hw.rules {
				srv := rule.rule.service

				var action string
				if rule.deny {
					action = "Drop"
				} else {
					action = "Accept"
				}
				srvName, _ := strings.CutPrefix(srv.name, "service:")
				name := srvName

				//Generate unique name for rule for each "install-on" instance
				for i := 2; rules[name] != nil; i++ {
					name = srvName + "-" + strconv.Itoa(i)
				}

				rules[name] = &chkpRule{
					Name:      name,
					Comments:  srv.description,
					Action:    chkpName(action),
					InstallOn: []chkpName{"Policy Targets"},
				}

				handleRuleObject := func(obj someObj) string {
					addr := obj.address(hw.natMap)
					name := strings.Replace(obj.String(), ":", "_", -1)
					objName := name
					if addr.IsSingleIP() {
						for i := 2; hosts[objName] != nil || networks[objName] != nil; i++ {
							if hosts[objName] != nil &&
								(addr.Addr().String() == hosts[objName].IPv4Address ||
									addr.Addr().String() == hosts[objName].IPv6Address) {
								break
							}
							objName = name + "_part-" + strconv.Itoa(i)
						}

						if _, found := hosts[objName]; !found {
							ruleHost := &chkpHost{}
							ruleHost.Name = objName
							if addr.Addr().Is6() {
								ruleHost.IPv6Address = addr.Addr().String()
							} else {
								ruleHost.IPv4Address = addr.Addr().String()
							}
							hosts[objName] = ruleHost
						}
					} else {
						for i := 2; networks[objName] != nil || hosts[objName] != nil; i++ {
							if networks[objName] != nil &&
								(addr.Addr().String() == networks[objName].Subnet4 && addr.Bits() == networks[objName].MaskLength4 ||
									addr.Addr().String() == networks[objName].Subnet6 && addr.Bits() == networks[objName].MaskLength6) {
								break
							}
							objName = name + "_part-" + strconv.Itoa(i)
						}
						if _, found := networks[objName]; !found {
							ruleNet := &chkpNetwork{}
							ruleNet.Name = objName
							if addr.Addr().Is6() {
								ruleNet.Subnet6 = addr.Addr().String()
								ruleNet.MaskLength6 = addr.Bits()
							} else {
								ruleNet.Subnet4 = addr.Addr().String()
								ruleNet.MaskLength4 = addr.Bits()
							}
							networks[objName] = ruleNet
						}
					}
					return objName
				}
				for _, src := range rule.src {
					objName := handleRuleObject(src)
					rules[name].Source = append(rules[name].Source, chkpName(objName))
				}
				for _, dst := range rule.dst {
					objName := handleRuleObject(dst)
					rules[name].Destination = append(rules[name].Destination, chkpName(objName))
				}

				var icmpNames = map[int]string{
					0:  "echo-reply",
					3:  "dest-unreach",
					4:  "source-quench",
					5:  "redirect",
					8:  "echo-request",
					11: "time-exceeded",
					12: "param-prblm",
					13: "timestamp",
					14: "timestamp-reply",
					15: "info-req",
					16: "info-reply",
					17: "mask-request",
					18: "mask-reply",
				}

				var icmpv6Names = map[int]string{
					1:   "destination-unreachable",
					2:   "packet_too-big",
					3:   "time-exceeded6",
					4:   "parameter-problem",
					128: "echo-request6",
					129: "echo-reply6",
					130: "multicast-listener-query",
					131: "multicast-listener-report",
					132: "multicast-listener-done",
					133: "router-solicitation",
					134: "router-advertisement",
					135: "neighbor-solicitation",
					136: "neighbor-advertisement",
					137: "redirect6",
					138: "router-renumbering",
					139: "ICMP-node-information-query",
					140: "ICMP-node-information-response",
					141: "inverse-neighbor-discovery",
					142: "inverse-neighbor-discovery2",
					144: "home-agent-address-discovery",
					145: "home-agent-address-discovery2",
					146: "mobile-prefix-solicitation",
					147: "mobile-prefix-advertisement",
				}

				for _, prt := range rule.prt {
					prtName := strings.ReplaceAll(prt.name, " ", "_")
					if strings.HasPrefix(prt.proto, "icmp") {
						rulePrt := &chkpICMP{}
						prtName = strings.ReplaceAll(prtName, "/", "_")
						rulePrt.Name = prtName
						rulePrt.IcmpType = &prt.icmpType
						rulePrt.proto = prt.proto

						if prt.icmpCode != -1 {
							rulePrt.IcmpCode = &prt.icmpCode
						} else {
							// If no code is given, we can use the already existing name of the type as service name.
							var name string
							if prt.proto == "icmp" {
								name = icmpNames[prt.icmpType]
							} else {
								name = icmpv6Names[prt.icmpType]
							}
							if name != "" {
								prtName = name
								goto ADDPRT
							}
						}
						icmp[prt] = rulePrt
					} else if prt.proto == "tcp" || prt.proto == "udp" {
						portRange := func(ports [2]int) string {
							result := strconv.Itoa(ports[0])
							if ports[0] != ports[1] {
								result += "-" + strconv.Itoa(ports[1])
							}
							return result
						}
						var sourcePort string
						if srcRange := rule.modifiers.srcRange; srcRange != nil {
							sourcePort = portRange(srcRange.ports)
							prtName = prt.proto + "_" + sourcePort + "." + portRange(prt.ports)
						}
						if _, found := tcpudp[prtName]; !found {
							rulePrt := &chkpTCPUDP{}
							rulePrt.Name = prtName
							rulePrt.Port = portRange(prt.ports)
							rulePrt.SourcePort = sourcePort
							rulePrt.proto = prt.proto
							tcpudp[prtName] = rulePrt
						}
					} else {
						rulePrt := &chkpSvOther{}
						rulePrt.Name = prtName
						rulePrt.IpProtocol, _ = strconv.Atoi(prt.proto)
						svOther[prtName] = rulePrt
					}
				ADDPRT:
					rules[name].Service = append(rules[name].Service, chkpName(prtName))
				}
			}
		}
		// Add rules for each vrf / install-on
		for _, k := range slices.Sorted(maps.Keys(rules)) {
			rule := rules[k]
			// Check for possible group creation, if at least 100 elements present.
			checkGroup := func(l *[]chkpName, name string) {
				slices.Sort(*l)
				*l = slices.Compact(*l)
				if len(*l) >= 100 {
					//To avoid same Groupname for source and destination of same rule
					groupName := name + rule.Name
					ruleGroup := &chkpGroup{
						Name:    groupName,
						Members: make([]chkpName, len(*l)),
					}
					for i, m := range *l {
						ruleGroup.Members[i] = m
					}
					config.Groups = append(config.Groups, ruleGroup)
					*l = []chkpName{chkpName(groupName)}
				}
			}

			checkGroup(&rule.Source, "SrcGrp_")
			checkGroup(&rule.Destination, "DstGrp_")

			targetRules = append(targetRules, rules[k])
		}
		targetRules = append(targetRules, &chkpRule{
			Name:        "Cleanup rule",
			Action:      "Drop",
			Source:      []chkpName{"Any"},
			Destination: []chkpName{"Any"},
			Service:     []chkpName{"Any"},
			InstallOn:   []chkpName{"Policy Targets"},
		})
		config.TargetRules[r.vrf] = targetRules
	}
	for _, k := range slices.Sorted(maps.Keys(hosts)) {
		config.Hosts = append(config.Hosts, hosts[k])
	}
	for _, k := range slices.Sorted(maps.Keys(networks)) {
		config.Networks = append(config.Networks, networks[k])
	}
	for _, k := range slices.Sorted(maps.Keys(tcpudp)) {
		switch tcpudp[k].proto {
		case "tcp":
			config.TCP = append(config.TCP, tcpudp[k])
		case "udp":
			config.UDP = append(config.UDP, tcpudp[k])
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(icmp), func(a, b *proto) int {
		if cm := cmp.Compare(a.icmpType, b.icmpType); cm != 0 {
			return cm
		}
		return cmp.Compare(a.icmpCode, b.icmpCode)
	}) {
		if icmp[k].proto == "icmp" {
			config.ICMP = append(config.ICMP, icmp[k])
		} else {
			config.ICMP6 = append(config.ICMP6, icmp[k])
		}
	}
	for _, k := range slices.Sorted(maps.Keys(svOther)) {
		config.SvOther = append(config.SvOther, svOther[k])
	}
}

func (c *spoc) printCheckpoint(r *router, dir string) {
	path := r.deviceName
	if r.ipV6 {
		path = "ipv6/" + path
	}

	// Collect VRF members.
	vrfMembers := r.vrfMembers
	if vrfMembers == nil {
		vrfMembers = []*router{r}
	}

	// Print info file in JSON format.
	infoData := c.getCodeInfo(vrfMembers)
	c.writeJson(filepath.Join(dir, path+".info"), infoData)

	config := &chkpConfig{}
	collectCheckpointRoutes(vrfMembers, config)
	c.collectCheckpointACLs(vrfMembers, config)

	// File for router
	routerFile := filepath.Join(dir, path)
	fd, err := os.OpenFile(routerFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		c.abort("Can't %v", err)
	}
	defer fd.Close()

	enc := json.NewEncoder(fd)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	enc.Encode(config)
}
