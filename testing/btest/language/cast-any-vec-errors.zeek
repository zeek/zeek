# @TEST-DOC: Test error cases for casting of any_vec()
#
# @TEST-EXEC: ZEEK_ALLOW_INIT_ERRORS=1 zeek -b %INPUT 1>&2
#
# @TEST-EXEC: btest-diff-remove-abspath .stderr


event zeek_init() &priority=0
	{
	# Too short for composite index.
	print any_vec(any_vec(192.168.0.1)) as set[addr, addr];
	print "NOT REACHED";
	}

event zeek_init() &priority=-1
	{
	# Hole at position 0, single index
	local any_vec_hole_at_0 = any_vec();
	any_vec_hole_at_0[1] = 192.168.0.1;
	print any_vec_hole_at_0 as set[addr];
	print "NOT REACHED";
	}

event zeek_init() &priority=-2
	{
	# Missing key at position 0, composite index
	local any_vec_hole_at_0 = any_vec();
	any_vec_hole_at_0[1] = any_vec(192.168.0.1, 192.168.0.2);
	print any_vec_hole_at_0 as set[addr, addr];
	print "NOT REACHED";
	}

event zeek_init() &priority=-3
	{
	# Wrong type
	print any_vec(any_vec(192.168.0.1)) as set[addr];
	print "NOT REACHED";
	}

type MyRecord: record  {
	a: addr;
	oa: addr &optional;
};

event zeek_init() &priority=-4
	{
	# Wrong type of an optional field. This was previously just ignored.
	print any_vec(192.168.0.1, "a string") as MyRecord;
	print "NOT REACHED";
	}
