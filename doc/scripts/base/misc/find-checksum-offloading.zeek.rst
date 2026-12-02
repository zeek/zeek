:tocdepth: 3

base/misc/find-checksum-offloading.zeek
=======================================
.. zeek:namespace:: ChecksumOffloading

Discover cases where the local interface is sniffed and outbound packets
have checksum offloading.  Load this script to receive a notice if it's
likely that checksum offload effects are being seen on a live interface or
in a packet trace file.

If :zeek:see:`PacketAnalyzer::checksum_policy` is
``PacketAnalyzer::AUTO``, this script also switches the checksum policy
to ``PacketAnalyzer::IGNORE`` when it detects checksum offloading, or to
``PacketAnalyzer::DROP_INVALID`` when it does not.

:Namespace: ChecksumOffloading
:Imports: :doc:`base/frameworks/notice </scripts/base/frameworks/notice/index>`

Summary
~~~~~~~
Redefinable Options
###################
============================================================================================== ====================================================================
:zeek:id:`ChecksumOffloading::bad_checksum_threshold`: :zeek:type:`double` :zeek:attr:`&redef` The fraction of received packets with a bad IP, TCP, or UDP checksum
                                                                                               above which checksum offloading is assumed.
:zeek:id:`ChecksumOffloading::check_interval`: :zeek:type:`interval` :zeek:attr:`&redef`       The interval which is used for checking packet statistics
                                                                                               to see if checksum offloading is affecting analysis.
:zeek:id:`ChecksumOffloading::min_packets`: :zeek:type:`count` :zeek:attr:`&redef`             The minimum number of received packets before a decision is made.
============================================================================================== ====================================================================


Detailed Interface
~~~~~~~~~~~~~~~~~~
Redefinable Options
###################
.. zeek:id:: ChecksumOffloading::bad_checksum_threshold
   :source-code: base/misc/find-checksum-offloading.zeek 23 23

   :Type: :zeek:type:`double`
   :Attributes: :zeek:attr:`&redef`
   :Default: ``0.05``

   The fraction of received packets with a bad IP, TCP, or UDP checksum
   above which checksum offloading is assumed. Each protocol is
   checked independently.

.. zeek:id:: ChecksumOffloading::check_interval
   :source-code: base/misc/find-checksum-offloading.zeek 18 18

   :Type: :zeek:type:`interval`
   :Attributes: :zeek:attr:`&redef`
   :Default: ``10.0 secs``

   The interval which is used for checking packet statistics
   to see if checksum offloading is affecting analysis.

.. zeek:id:: ChecksumOffloading::min_packets
   :source-code: base/misc/find-checksum-offloading.zeek 29 29

   :Type: :zeek:type:`count`
   :Attributes: :zeek:attr:`&redef`
   :Default: ``20``

   The minimum number of received packets before a decision is made.
   Until then, the check is rescheduled every
   :zeek:see:`ChecksumOffloading::check_interval`. A final check
   always happens at :zeek:see:`zeek_done`, regardless of this value.


