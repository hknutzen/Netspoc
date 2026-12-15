package pass1

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/hknutzen/Netspoc/go/pkg/conf"
	"github.com/hknutzen/Netspoc/go/pkg/oslink"
	"github.com/spf13/pflag"
)

func ExportNetvisMain(d oslink.Data) int {
	fs := pflag.NewFlagSet(d.Args[0], pflag.ContinueOnError)

	// Setup custom usage function.
	fs.Usage = func() {
		fmt.Fprintf(d.Stderr,
			"Usage: %s [options] FILE|DIR\n%s",
			d.Args[0], fs.FlagUsages())
	}

	// Command line flags
	quiet := fs.BoolP("quiet", "q", false, "Don't print progress messages")
	if err := fs.Parse(d.Args[1:]); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 1
		}
		fmt.Fprintf(d.Stderr, "Error: %s\n", err)
		fs.Usage()
		return 1
	}

	// Argument processing
	args := fs.Args()
	if len(args) != 1 {
		fs.Usage()
		return 1
	}
	path := args[0]

	cnf := conf.ConfigFromFile(path)
	cnf.Quiet = *quiet

	return toplevelSpoc(d, cnf, func(c *spoc) {
		c.exportNetvis(d.Stdout, path)
	})
}

type visBase struct {
	Id        string        `json:"id"`
	Type      string        `json:"type"`
	InArea    string        `json:"in_area,omitempty"`
	Address   string        `json:"address,omitempty"`
	Address2  string        `json:"address2,omitempty"`
	Neighbors []visNeighbor `json:"neighbors"`
}

type visNeighbor struct {
	Id            string `json:"id"`
	NeighborCount int    `json:"neighbor_count"`
	IsTunnel      bool   `json:"is_tunnel,omitzero"`
}
type visNetwork struct {
	visBase
	Hosts []string `json:"hosts"`
}

type visRouter = visBase

type visArea struct {
	Id              string        `json:"id"`
	Type            string        `json:"type"`
	InArea          string        `json:"in_area,omitempty"`
	Border          []string      `json:"border,omitempty"`
	InclusiveBorder []string      `json:"inclusive_border,omitempty"`
	Networks        []string      `json:"networks"`
	Routers         []string      `json:"routers"`
	ChildAreas      []string      `json:"child_areas,omitempty"`
	Neighbors       []visNeighbor `json:"neighbors,omitempty"`
}

func (c *spoc) exportNetvis(stdout io.Writer, path string) {
	c.readNetspoc(path)
	c.setZone()
	networks := make(map[string]visNetwork)
	routers := make(map[string]visRouter)
	areas := make(map[string]visArea)

	// Determine the area each router belongs to.
	home := c.routerHome()

	// Areas, networks and routers sorted by name, for deterministic output.
	areaList := slices.SortedFunc(maps.Values(c.symTable.area),
		func(a, b *area) int { return strings.Compare(a.name, b.name) })
	netList := slices.SortedFunc(maps.Values(c.symTable.network),
		func(a, b *network) int { return strings.Compare(a.name, b.name) })
	routerList := slices.SortedFunc(maps.Values(c.symTable.router),
		func(a, b *router) int { return strings.Compare(a.name, b.name) })

	// Map each boundary interface to the areas it borders.
	// Duplicates are harmless: consumers count each area once.
	roleInAreas := make(map[*routerIntf][]*area)
	for _, a := range areaList {
		for _, intf := range a.border {
			roleInAreas[intf] = append(roleInAreas[intf], a)
		}
		for _, intf := range a.inclusiveBorder {
			roleInAreas[intf] = append(roleInAreas[intf], a)
		}
	}

	// Child areas and networks per area, in deterministic order.
	childAreas := make(map[*area][]*area)
	for _, b := range areaList {
		if a := b.inArea; a != nil {
			childAreas[a] = append(childAreas[a], b)
		}
	}
	areaNetworks := make(map[*area][]*network)
	for _, n := range netList {
		if a := n.zone.inArea; a != nil {
			areaNetworks[a] = append(areaNetworks[a], n)
		}
	}
	// Neighboring objects of each area.
	neighborList := make(map[*area][]string)
	for _, a := range areaList {
		if l := areaNeighborsReal(a, home); l != nil {
			neighborList[a] = l
		}
	}
	areaCount := make(map[*area]int)
	areaCountByName := make(map[string]int)
	for _, a := range areaList {
		count := areaNeighborCount(a, neighborList)
		areaCount[a] = count
		areaCountByName[a.name] = count
	}
	routerByName := make(map[string]*router, len(routerList))
	for _, r := range routerList {
		routerByName[r.name] = r
	}
	netByName := make(map[string]*network, len(netList))
	for _, n := range netList {
		netByName[n.name] = n
	}

	for _, a := range areaList {
		areas[a.name] = getVisArea(a, home, routerList,
			visAreaNeighbors(neighborList[a], home, roleInAreas, areaCountByName, routerByName, netByName),
			childAreas[a], areaNetworks[a])
	}

	for _, n := range c.symTable.network {
		getVisNetwork(n, networks, home, roleInAreas, areaCount)
	}
	for _, r := range c.symTable.router {
		getVisRouter(r, routers, home, roleInAreas, areaCount)
	}
	data := struct {
		Network map[string]visNetwork `json:"network"`
		Router  map[string]visRouter  `json:"router"`
		Area    map[string]visArea    `json:"area"`
	}{
		networks, routers, areas,
	}
	json.MarshalWrite(stdout, data,
		json.Deterministic(true),
		json.FormatNilSliceAsNull(true),
	)
	fmt.Fprintln(stdout)

}

// areaNeighborsReal determines the real neighboring objects of an area,
// i.e. the networks and routers on the other side of its borders.
// Both border and inclusive_border interfaces are considered:
// Across a border interface the router lies outside the area,
// across an inclusive border interface the network lies outside.
// A neighboring area on the other side is reported as well, but not
// an enclosing or enclosed area.
// Areas are reported first, all objects sorted by name.
func areaNeighborsReal(a *area, home map[*router]*area) []string {
	var areaIDs, objectIDs []string
	seen := make(map[string]bool)
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			if isAreaID(id) {
				areaIDs = append(areaIDs, id)
			} else {
				objectIDs = append(objectIDs, id)
			}
		}
	}
	// Area x is a neighbor unless it is a, an ancestor or a descendant.
	includeArea := func(x *area) bool {
		return x != nil && x != a && !areaIsAncestor(x, a) && !areaIsAncestor(a, x)
	}
	// Across a border interface the router is outside the area.
	for _, intf := range a.border {
		r := intf.router
		if r.origRouter != nil {
			r = r.origRouter
		}
		add(r.name)
		if x := home[r]; includeArea(x) {
			add(x.name)
		}
	}
	// Across an inclusive border interface the network is outside the area.
	for _, intf := range a.inclusiveBorder {
		n := intf.network
		add(n.name)
		if x := n.zone.inArea; includeArea(x) {
			add(x.name)
		}
	}
	// Report area neighbors first, each group sorted by name.
	slices.Sort(areaIDs)
	slices.Sort(objectIDs)
	return append(areaIDs, objectIDs...)
}

// isAreaID returns true, if id denotes an area.
func isAreaID(id string) bool {
	return strings.HasPrefix(id, "area:")
}

// routerHome maps each router to its home area: the smallest area it is a
// managed router of, or for unmanaged routers the smallest area of its
// interfaces.
func (c *spoc) routerHome() map[*router]*area {
	home := make(map[*router]*area)
	// A dual-stack router is exported as a single object, but its IPv4 and
	// IPv6 parts are stored separately. Store the home area for both parts.
	setHome := func(r *router, a *area) {
		home[r] = a
		if r6 := r.combined46; r6 != nil {
			home[r6] = a
		}
	}
	hasHome := func(r *router) bool {
		if _, found := home[r]; found {
			return true
		}
		if r6 := r.combined46; r6 != nil {
			_, found := home[r6]
			return found
		}
		return false
	}
	// ascendingAreas is ordered by size, then name; the first match is smallest.
	for _, a := range c.ascendingAreas {
		for _, r := range a.managedRouters {
			if !hasHome(r) {
				setHome(r, a)
			}
		}
	}
	// Routers without managed area. Check the interfaces of both parts of a
	// dual-stack router: the relevant part is not always the IPv4 one.
	for _, r := range c.symTable.router {
		if r.managed != "" {
			continue
		}
		if hasHome(r) {
			continue
		}
		var smallest *area
		for _, x := range []*router{r, r.combined46} {
			if x == nil {
				continue
			}
			intfs := x.origIntfs
			if intfs == nil {
				intfs = x.interfaces
			}
			for _, intf := range intfs {
				if a := intf.network.zone.inArea; a != nil {
					if smallest == nil || areaSmaller(a, smallest) {
						smallest = a
					}
				}
			}
		}
		if smallest != nil {
			setHome(r, smallest)
		}
	}
	return home
}

// areaSmaller reports whether a is smaller than b, or equal in size with a
// smaller name.
func areaSmaller(a, b *area) bool {
	sa, sb := areaSize(a), areaSize(b)
	return sa < sb || (sa == sb && a.name < b.name)
}

func areaSize(a *area) int {
	return len(a.zones) + len(a.managedRouters)
}

// areaIsAncestor returns true, if area a is strictly nested in area b.
func areaIsAncestor(a, b *area) bool {
	if a == nil {
		return false
	}
	for up := a.inArea; up != nil; up = up.inArea {
		if up == b {
			return true
		}
	}
	return false
}

// getVisArea builds the visArea node. Its routers are the entries of
// routerList whose home area is a; networks, child areas and neighbors are
// passed in precomputed.
func getVisArea(a *area, home map[*router]*area, routerList []*router, neighbors []visNeighbor, childAreas []*area, networks []*network) visArea {
	node := visArea{
		Id:   a.name,
		Type: "area",
	}
	if a.inArea != nil {
		node.InArea = a.inArea.name
	}
	for _, intf := range a.border {
		node.Border = append(node.Border, intf.name)
	}
	for _, intf := range a.inclusiveBorder {
		node.InclusiveBorder = append(node.InclusiveBorder, intf.name)
	}
	// Networks are precomputed from zone.inArea, not from a.zones, because
	// networks next to a crypto hub are not tracked in a.zones.
	for _, n := range networks {
		node.Networks = append(node.Networks, n.name)
	}
	seen := make(map[*router]bool)
	addRouter := func(r *router) {
		if seen[r] || home[r] != a {
			return
		}
		seen[r] = true
		node.Routers = append(node.Routers, r.name)
	}
	// Add routers whose home area is a: managed routers plus unmanaged routers
	// located inside the area. routerList is sorted by name, so the result is
	// deterministic.
	for _, r := range routerList {
		addRouter(r)
	}
	node.Neighbors = neighbors
	for _, b := range childAreas {
		node.ChildAreas = append(node.ChildAreas, b.name)
	}
	return node
}

// routerNeighborCount counts a router's adjacent networks plus the
// neighboring areas it borders on (border or inclusive_border), excluding
// its home area and enclosing areas. Dual-stack objects are counted once.
func routerNeighborCount(r *router, home map[*router]*area, roleInAreas map[*routerIntf][]*area) int {
	seenNets := make(map[string]bool)
	add := func(r *router) {
		for _, intf := range r.interfaces {
			seenNets[intf.network.name] = true
		}
	}
	add(r)
	if r.isCombined46() {
		add(r.combined46)
	}
	count := len(seenNets)
	h := home[r]
	seenAreas := make(map[string]bool)
	checkAreas := func(r *router) {
		for _, intf := range r.interfaces {
			for _, a := range roleInAreas[intf] {
				if seenAreas[a.name] || a == h || areaIsAncestor(h, a) {
					continue
				}
				seenAreas[a.name] = true
				count++
			}
		}
	}
	checkAreas(r)
	if r.isCombined46() {
		checkAreas(r.combined46)
	}
	return count
}

// networkNeighborCount counts a network's adjacent routers plus the
// neighboring areas that have one of them as border or inclusive_border,
// excluding the network's own area and enclosing areas. Dual-stack objects
// are counted once.
func networkNeighborCount(n *network, roleInAreas map[*routerIntf][]*area) int {
	seenRouters := make(map[string]bool)
	add := func(n *network) {
		for _, intf := range n.interfaces {
			r := intf.router
			if r.origRouter != nil {
				r = r.origRouter
			}
			seenRouters[r.name] = true
		}
	}
	add(n)
	if n.isCombined46() {
		add(n.combined46)
	}
	count := len(seenRouters)
	a := n.zone.inArea
	seenAreas := make(map[string]bool)
	checkAreas := func(n *network) {
		for _, intf := range n.interfaces {
			for _, x := range roleInAreas[intf] {
				if seenAreas[x.name] || x == a || areaIsAncestor(a, x) {
					continue
				}
				seenAreas[x.name] = true
				count++
			}
		}
	}
	checkAreas(n)
	if n.isCombined46() {
		checkAreas(n.combined46)
	}
	return count
}

// areaNeighborCount counts the boundary interfaces of an area plus its
// neighboring areas.
func areaNeighborCount(a *area, neighborList map[*area][]string) int {
	count := len(a.border) + len(a.inclusiveBorder)
	for _, id := range neighborList[a] {
		if isAreaID(id) {
			count++
		}
	}
	return count
}

func visAreaNeighbors(ids []string, home map[*router]*area, roleInAreas map[*routerIntf][]*area, areaCountByName map[string]int, routerByName map[string]*router, netByName map[string]*network) []visNeighbor {
	out := make([]visNeighbor, 0, len(ids))
	for _, id := range ids {
		n := visNeighbor{Id: id}
		switch {
		case isAreaID(id):
			n.NeighborCount = areaCountByName[id]
		case strings.HasPrefix(id, "router:"):
			if r := routerByName[id]; r != nil {
				n.NeighborCount = routerNeighborCount(r, home, roleInAreas)
			}
		case strings.HasPrefix(id, "network:"):
			if n2 := netByName[id]; n2 != nil {
				n.NeighborCount = networkNeighborCount(n2, roleInAreas)
			}
		}
		out = append(out, n)
	}
	return out
}

func getVisNetwork(net *network, networks map[string]visNetwork, home map[*router]*area, roleInAreas map[*routerIntf][]*area, areaCount map[*area]int) {
	var node visNetwork
	node.Id = net.name
	node.Type = "network"
	if net.ipType != unnumberedIP {
		node.Address = net.ipp.String()
		if net2 := net.combined46; net2 != nil {
			node.Address2 = net2.ipp.String()
		}
	}

	if a := net.zone.inArea; a != nil {
		node.InArea = a.name
	}

	seenAreas := make(map[*area]bool)
	addNeighbors := func(net *network, ignoreCombined bool) {
		// Keep router neighbors first, preserving the existing output order.
		for _, in := range net.interfaces {
			if ignoreCombined && in.isCombined46() {
				continue
			}
			r := in.router
			if r.origRouter != nil {
				r = r.origRouter
			}
			node.Neighbors = append(node.Neighbors,
				visNeighbor{Id: r.name, NeighborCount: routerNeighborCount(r, home, roleInAreas)})
		}
		for _, in := range net.interfaces {
			if ignoreCombined && in.isCombined46() {
				continue
			}
			// Add neighboring areas at this network's boundary interfaces,
			// excluding its own area and enclosing areas.
			for _, a := range roleInAreas[in] {
				if seenAreas[a] || a == net.zone.inArea || areaIsAncestor(net.zone.inArea, a) {
					continue
				}
				seenAreas[a] = true
				node.Neighbors = append(node.Neighbors,
					visNeighbor{Id: a.name, NeighborCount: areaCount[a]})
			}
		}
	}

	addNeighbors(net, false)
	if net.isCombined46() {
		addNeighbors(net.combined46, true)
	}

	for _, h := range net.hosts {
		node.Hosts = append(node.Hosts, h.name)
	}
	networks[net.name] = node
}

func getVisRouter(r *router, routers map[string]visRouter, home map[*router]*area, roleInAreas map[*routerIntf][]*area, areaCount map[*area]int) {
	var node visRouter
	node.Id = r.name

	var intfs intfList
	getIntfs := func(r *router) intfList {
		intfs = r.origIntfs
		if intfs == nil {
			intfs = r.interfaces
		}
		return intfs
	}
	intfs = getIntfs(r)

	routerArea := home[r]

	var typ = "router"
	if r.managed == "" {
		if r.routingOnly {
			typ += ": routing_only"
		}
	} else {
		typ += ": " + r.managed
	}

	node.Type = typ

	seen := make(map[string]bool)

	addNeighbors := func(intf *routerIntf, ignoreCombined bool) {
		if !(ignoreCombined && intf.isCombined46()) {
			if intf.network.ipType == tunnelIP {
				for _, intf2 := range intf.network.interfaces {
					if intf2.router != r {
						node.Neighbors = append(node.Neighbors,
							visNeighbor{Id: intf2.router.name, NeighborCount: routerNeighborCount(intf2.router, home, roleInAreas), IsTunnel: true})
					}
				}
			} else {
				node.Neighbors = append(node.Neighbors,
					visNeighbor{Id: intf.network.name, NeighborCount: networkNeighborCount(intf.network, roleInAreas)})
				// Add neighboring area unless it is the router's home area
				// or an enclosing area.
				addArea := func(a *area) {
					if a != nil && a != routerArea && !areaIsAncestor(routerArea, a) &&
						!seen[a.name] && r.managed != "" {
						node.Neighbors = append(node.Neighbors,
							visNeighbor{Id: a.name, NeighborCount: areaCount[a]})
						seen[a.name] = true
					}
				}
				addArea(intf.network.zone.inArea)
				// Add areas this interface borders on.
				for _, a := range roleInAreas[intf] {
					addArea(a)
				}
			}
		}
	}

	for _, intf := range intfs {
		addNeighbors(intf, false)
	}

	if r.isCombined46() {
		for _, intf := range getIntfs(r.combined46) {
			addNeighbors(intf, true)
		}
	}

	if routerArea != nil {
		node.InArea = routerArea.name
	}
	routers[r.name] = node
}
