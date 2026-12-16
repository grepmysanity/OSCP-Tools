FROM debian:latest

RUN apt-get update
RUN apt-get install -y ca-certificates gnupg wget

RUN wget -q -O - https://archive.kali.org/archive-key.asc  | apt-key add -
RUN echo "deb http://http.kali.org/kali kali-rolling main contrib non-free" >> /etc/apt/sources.list
RUN apt-get update

# The tools the plugin set invokes by name; see "Requirements" in README.md.
RUN apt-get install -y python3 python3-pip git seclists curl dnsrecon enum4linux enum4linux-ng \
    feroxbuster gobuster ffuf dirb dirsearch impacket-scripts nbtscan nikto nmap onesixtyone \
    oscanner redis-tools smbclient smbmap snmp sslscan sipvicious tnscmd10g whatweb wpscan \
    droopescan joomscan cewl arjun katana git-dumper netexec kerbrute ldap-utils ike-scan \
    nfs-common rpcbind chromium exploitdb

# Install this repository, not upstream: the engine changes, the plugin set and the configuration
# all live here.
COPY . /opt/super-autorecon
RUN python3 -m pip install --break-system-packages /opt/super-autorecon


CMD ["/bin/bash"]
