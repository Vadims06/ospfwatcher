# OSPF Watcher Release Notes v4.2.0

* **An outage of Topolograph loses no changes.** The watcher keeps them in a file of up to 500 MB and sends them in order when Topolograph answers again. A restart of the watcher starts with a new complete topology instead.
* **Events carry the time of the change.** An event is written when the LSA arrives, with the time of that packet, also for a neighbor on a LAN.
* **Traffic engineering on LANs.** The topology carries the TE attributes of LAN links, and a withdrawn TE LSA removes them.
* **Host up/down events are gone.** They repeated the adjacency events of the same router.
* **Unnumbered links.** Parallel unnumbered links between two routers stay separate links.
* **Self-hosted Topolograph.** The watcher works with a self-hosted Topolograph 3 that has an activation code.
* **Docker install.** The watcher sends its events to Topolograph itself; Fluent Bit and Logstash remain for ELK, Zabbix, Loki and webhooks. The image connects over HTTPS, and each watcher gets a management network with a free subnet, so another Docker network on `172.20.20.0/24` no longer stops the install.

## Upgrade
Upgrade Topolograph first, then run the command from **Monitoring → + Add watcher** again. With the Docker install every watcher of the host restarts once, and the Fluent Bit that delivered events to Topolograph is removed. A Fluent Bit or Logstash you run for your own exports stays.

## Compatibility

| OSPF Watcher | Topolograph |
|---|---|
| v4.2.0 | the release published together with it, or later |
