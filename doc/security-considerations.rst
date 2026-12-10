
.. _security-considerations:

=========================
 Security Considerations
=========================

When running Zeek, you should be aware of the security implications involved,
and consider available options to protect your systems from harm.

Zeek is a complex application. As a network monitor, it processes fundamentally
untrusted input in every packet it inspects, regardless of whether that's live
traffic or recorded into a pcap file. By transmitting carefully crafted packets,
attackers can try to evade Zeek's analysis, or---worse---try to exploit Zeek's
protocol parsers for nefarious purposes.

A Zeek cluster consists of a set of communicating system processes, possibly on
multiple machines (we'll say more about this :ref:`later
<devel-cluster-architectures>`), so as a distributed system Zeek faces
additional threats from eavesdropping, denial of service, and untrusted
input. The cluster's internal communication is structured around messages sent
by `publishing` to various `topics` and received by `subscribing` to such
topics. That is, all members of the cluster communicate as equals. Add to this
the fact that Zeek often runs as root, and caution is clearly warranted.

Hardening your setup against these threats is an advanced topic, and you don't
need to figure out all of this right away. For now, just keep in mind that Zeek
is security-critical infrastructure and you'll need to treat it as such.

This page focuses on deployment hardening. The
`Zeek Security Model <https://github.com/zeek/zeek/blob/master/SECURITY_MODEL.md>`_
describes the actors, trust boundaries, and protected properties used for
engineering and vulnerability assessment. To report a suspected vulnerability,
follow Zeek's `security reporting process
<https://zeek.org/security-reporting/>`_.

Protective Measures
===================

The following lists steps you can take to protect your Zeek cluster.

* Isolate your Zeek cluster from the outside world. On physical networks, place
  Zeek in a dedicated, access-controlled management network, firewalled from
  production networks. In containerized or virtual networks, apply similar
  isolation primitives. Double-check external port reachability.

* Configure encrypted cluster communication to protect against message
  eavesdropping and to authenticate endpoints, particularly if you run a
  multi-machine cluster. Starting with Zeek 8.2., the :ref:`ZeroMQ cluster
  backend <cluster_backend_zeromq>` can automatically configure encryption in
  such settings. The :ref:`Broker cluster backend <broker-framework>` uses
  unauthenticated encryption by default to protect against eavesdropping, but
  you can provide additional credentials to authenticate the nodes. See `here
  <https://github.com/zeek/zeek/blob/master/testing/btest/broker/remote_event_ssl_auth.zeek>`_
  for an example.

* In newer versions of Zeek, :ref:`ZeekControl <invoking-zeekctl>` uses Zeek's
  :ref:`WebSocket API <websocket-api>` to interact through the manager with
  other Zeek cluster nodes. The manager process listens for WebSocket connections
  on ``127.0.0.1:27759`` by default. The WebSocket API does not feature any
  authentication or authorization mechanisms and assumes localhost is trusted.
  See also the :ref:`WebSocket API documentation <websocket-api-security-considerations>`.

* On Linux, consider the ``CAP_NET_RAW`` and ``CAP_NET_ADMIN`` capabilities to
  avoid the need to run Zeek as root. You can `extend zeekctl to support this
  <https://github.com/userjack6880/zeekctl-setcap/tree/master>`_, or use
  systemd's `built-in capabilities management
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#AmbientCapabilities=>`_
  to apply them.

* Zeek logs often contain sensitive operational information, including internal
  hostnames, URLs, protocol metadata, and other network‑derived information.
  Ensure that both the log directory and the individual log files are not
  world‑readable or writable, and restrict access to authorized users and
  processes. Misconfigured permissions can expose sensitive network information
  and undermine the confidentiality of security logs.

* When managing a multi-host cluster, ZeekControl uses SSH from the manager to run
  commands and deploy configuration and policy files on the other cluster hosts. The
  account used by ZeekControl therefore must have administrative access across the
  cluster. Protect its SSH credentials and restrict the account's access to the systems
  and operations required to manage the Zeek cluster.

* When using the systemd generator, configuration values from ``zeek.conf`` are
  incorporated directly into generated systemd unit files. Because these values
  influence how Zeek services are launched, ``zeek.conf`` must be treated as a
  trusted configuration source. Ensure that access to ``zeek.conf`` is restricted
  and that configuration values are validated to avoid unintended effects in the
  generated unit files.

* Operators should distinguish between cryptographic mechanisms used to secure
  Zeek deployments, including cluster communications, log transport, and
  associated management interfaces, and those observed in monitored network
  traffic. Advances in classical and quantum cryptanalysis may accelerate the
  retirement of previously trusted algorithms. Operators should maintain
  inventories of cryptographic assets, algorithms, and dependencies, prioritize
  cryptographic agility, monitor authoritative security advisories, and prepare
  for migration to standardized post-quantum cryptographic mechanisms where
  supported. Passive network observations can inform cryptographic exposure
  assessments and migration planning but should not be interpreted as a
  comprehensive cryptographic inventory or assurance of cryptographic security.
