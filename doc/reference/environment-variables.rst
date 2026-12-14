.. _environment-variables:

#####################
Environment Variables
#####################

Zeek reads the following environment variables when it starts. These are the
variables that ``zeek --help`` lists.

.. warning::

   These variables are meant for advanced users. Most of them override a
   default that Zeek or ZeekControl already sets correctly, so setting one can
   change Zeek's behavior in ways that are easy to miss.

.. list-table::
   :header-rows: 1

   * - Variable
     - Description
     - Read in
   * - ``ZEEKPATH``
     - Colon-separated search path for Zeek scripts. Defaults to the script
       directories of the installation.
     - :file:`src/util.cc`
   * - ``ZEEK_PLUGIN_PATH``
     - Search path for dynamic plugins. Defaults to the plugin directory of
       the installation.
     - :file:`src/util.cc`
   * - ``ZEEK_PLUGIN_ACTIVATE``
     - Comma-separated list of plugins to always activate.
     - :file:`src/util.cc`
   * - ``ZEEK_PREFIXES``
     - Colon-separated list of script prefixes, in addition to the ones given
       with ``-p``.
     - :file:`src/zeek-setup.cc`
   * - ``ZEEK_DNS_FAKE``
     - If set, Zeek does not perform DNS lookups.
     - :file:`src/Options.cc`
   * - ``ZEEK_DNS_RESOLVER``
     - Address of the DNS resolver to use. By default Zeek uses the first IPv4
       address in :file:`/etc/resolv.conf`.
     - :file:`src/DNS_Mgr.cc`
   * - ``ZEEK_SEED_VALUES``
     - Space-separated list of seeds for Zeek's random number generators.
     - :file:`src/zeek-setup.cc`
   * - ``ZEEK_SEED_FILE``
     - File to load the random seeds from. The ``-G`` option takes precedence.
     - :file:`src/zeek-setup.cc`
   * - ``ZEEK_LOG_SUFFIX``
     - File extension of ASCII log files. Defaults to ``log``.
     - :file:`src/util.cc`
   * - ``ZEEK_PROFILER_FILE``
     - Output file for script execution statistics.
     - :file:`src/ScriptCoverageManager.cc`
   * - ``ZEEK_DISABLE_ZEEKYGEN``
     - If set, disables Zeekygen documentation support.
     - :file:`src/zeekygen/Manager.cc`
   * - ``ZEEK_DEBUG_LOG_STREAMS``
     - Debug streams to enable, like the ``-B`` option. Only has an effect in
       debug builds.
     - :file:`src/zeek-setup.cc`
   * - ``ZEEK_DEBUG_LOG_STDERR``
     - If set, debug logs go to stderr instead of :file:`debug.log`. Only has
       an effect in debug builds.
     - :file:`src/zeek-setup.cc`

Zeek also reads further environment variables, for example to control script
optimization and the Spicy toolchain. Those are meant for Zeek development and
may change between releases without notice, so they are not listed here.
