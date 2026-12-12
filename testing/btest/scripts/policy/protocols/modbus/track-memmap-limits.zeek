# @TEST-DOC: Test that the modbus/track-memmap policy holds each limit at its configured value and that each weird reports its own limit.
#
# @TEST-EXEC: zeek -b -r $TRACES/modbus/track-memmap-memory-exhaustion.pcap %INPUT >out
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut name addl weird.log

@load base/protocols/modbus
@load policy/protocols/modbus/track-memmap
@load base/frameworks/notice/weird

redef Modbus::max_device_registers=7;
redef Modbus::max_slave_registers=3;

global most_devices = 0;
global most_registers = 0;

event modbus_read_holding_registers_response(c: connection, headers: ModbusHeaders, registers: ModbusRegisters) &priority=-10
	{
	if ( |Modbus::device_registers| > most_devices )
		most_devices = |Modbus::device_registers|;

	for ( _, regs in Modbus::device_registers )
		if ( |regs| > most_registers )
			most_registers = |regs|;
	}

event zeek_done()
	{
	print fmt("most devices tracked: %d (limit %d)", most_devices, Modbus::max_device_registers);
	print fmt("most registers tracked per device: %d (limit %d)", most_registers, Modbus::max_slave_registers);
	}
