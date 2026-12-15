# export-netvis 1 "" Netspoc "User Manual"

# NAME

export-netvis - Export network topology to JSON format for visualization

# SYNOPSIS

export-netvis [options] FILE|DIR

# DESCRIPTION

This program reads a Netspoc configuration and exports the network topology
as JSON data to **standard output (STDOUT)**. The output includes information 
about networks, routers, and their interconnections, which can be used for 
visualization purposes.

The JSON output contains:

- **Networks**: IP addresses, areas, connected routers, hosts, and neighboring areas
- **Routers**: Type (managed/routing_only), home area, connected networks, tunnel information, and neighboring areas
- **Areas**: Borders, member networks and routers, nested areas, and neighboring objects
- **Relationships**: Neighbor connections between networks, routers, and areas

This data can be used by visualization tools to create graphical representations
of the network topology.

# OPTIONS

**-q**, **--quiet**
:   Don't print progress messages.

**-h**, **--help**
:   Print a brief help message and exit.

# OUTPUT FORMAT

The output is a JSON object with three main sections:

- `network`: A map of network objects with their properties and neighbors
- `router`: A map of router objects with their properties and connected networks
- `area`: A map of security areas with their members and neighboring objects

Neighbors of networks, routers, and areas are objects with these fields:

- `id`: Name of the neighboring object
- `neighbor_count`: Number of neighbors of the referenced object
- `is_tunnel`: Set to `true` if the connection is a tunnel

Each network object includes:

- `id`: Network name
- `type`: Object type (network)
- `address`: IPv4 or IPv6 address/prefix
- `address2`: Address of the second IP family of a dual-stack network
- `in_area`: Area name (if applicable)
- `neighbors`: List of connected routers and neighboring areas
- `hosts`: List of hosts in the network

Each router object includes:

- `id`: Router name
- `type`: Router type (managed model or routing_only)
- `in_area`: Area name of the router's home area (if applicable)
- `neighbors`: List of connected networks and neighboring areas

Each area object includes:

- `id`: Area name
- `type`: Object type (area)
- `in_area`: Name of the enclosing area (if applicable)
- `border`: Interfaces at the area border. The router is outside the area,
  the network is inside.
- `inclusive_border`: Interfaces at the area border. The network is outside
  the area, the router is inside.
- `networks`: Networks inside the area
- `routers`: Routers inside the area
- `child_areas`: Areas directly nested in this area
- `neighbors`: Networks, routers and areas on the other side of the area border

# EXAMPLES

Export topology from Netspoc configuration in directory `netspoc/`:

`export-netvis netspoc/`

Export topology quietly without progress messages:

`export-netvis -q netspoc/`

# COPYRIGHT AND DISCLAIMER

(c) 2025 by Dominik Kunkel, netspoc@drachionix.eu

(c) 2025 by Heinz Knutzen, heinz.knutzen@googlemail.com

This program is part of Netspoc, a Network Security Policy Compiler.
http://hknutzen.github.com/Netspoc

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License along
with this program; if not, write to the Free Software Foundation, Inc.,
51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.