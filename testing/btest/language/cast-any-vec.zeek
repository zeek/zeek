# @TEST-DOC: Demo casting of vector of any instances to various container types to replace the broker::data / Broker::Data special code.
#
# @TEST-EXEC: zeek -b %INPUT >out
#
# @TEST-EXEC: btest-diff-remove-abspath out

type MyRecord: record  {
	a: addr;
	oa: addr &optional;
	c: count;
	oc: count &optional;
};

type NestMyRecordAndAny: record {
	r1: MyRecord;
	a: any;
};

event zeek_init()
	{
	print "=== as record";
	local rvec1 = any_vec(10.0.0.1, 127.0.0.1, 42, 4711);
	local r1 = rvec1 as MyRecord;
	print "r1", type_name(r1), r1;

	# Missing trailing optional field
	local rvec2 = any_vec(10.0.0.1, 127.0.0.1, 42);
	local r2 = rvec2 as MyRecord;
	print "r2", type_name(r2), r2;

	# Holes in a vector for unset fields.
	local rvec3 = any_vec();
	rvec3[0] = 192.168.0.1;
	rvec3[2] = 4711;
	local r3 = rvec3 as MyRecord;
	print "r3", type_name(r3), r3;

	print "=== as record nest";
	local nrvec1 = any_vec(rvec1, 192.168.0.1);
	local nr1 = nrvec1 as NestMyRecordAndAny;
	print "nr1", type_name(nr1), nr1;

	local nrvec2 = any_vec(rvec2, table([1, "one"] = "one"));
	local nr2 = nrvec2 as NestMyRecordAndAny;
	print "nr2", type_name(nr2), nr2;

	local nrvec3 = any_vec(rvec3, any_vec(any_vec(1, "one"), "one"));
	local nr3 = nrvec3 as NestMyRecordAndAny;
	print "nr3", type_name(nr3), nr3;
	local nr3a = nr3$a as table[count, string] of string;
	print "nr3a", type_name(nr3a), nr3a;

	print "=== as set";
	local set1 = any_vec(any_vec(1, 2), any_vec(3, 4)) as set[count, count];
	print "set1", type_name(set1), set1;
	local set2 = any_vec(any_vec(1, "one"), any_vec(2, "two")) as set[count, string];
	print "set2", type_name(set2), set2;
	local set3 = any_vec(127.0.0.1, 192.168.0.1) as set[addr];
	print "set3", type_name(set3), set3;

	print "=== as table";
	local tbl1 = any_vec(any_vec(1, 2), 3, any_vec(4, 5), 6) as table[count, count] of count;
	print "tbl1", type_name(tbl1), tbl1;
	local tbl2 = any_vec(any_vec(1, "one"), rvec1, any_vec(2, "two"), rvec2) as table[count, string] of MyRecord;
	print "tbl2", type_name(tbl2), tbl2;
	local tbl3 = any_vec(192.168.0.1, rvec1, 192.68.0.2, rvec2) as table[addr] of MyRecord;
	print "tbl3", type_name(tbl3), tbl3;
	}
