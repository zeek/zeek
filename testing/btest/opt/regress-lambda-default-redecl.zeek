# @TEST-DOC: ZAM must retain lambdas in defaults from superseded declarations.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

type MyFunc: function();

export {
	global do_thing: function(f: MyFunc &default=function() { print 1; });
}

function do_thing(f: MyFunc &default=function() { print 2; })
	{
	f();
	}

event zeek_init()
	{
	do_thing();
	}
