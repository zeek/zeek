# @TEST-DOC: Verify Broker rejects hash opaques whose serialized OpenSSL state has an invalid buffered-byte count.
#
# @TEST-GROUP: broker
#
# @TEST-PORT: BROKER_PORT
#
# @TEST-EXEC: btest-bg-run recv "zeek -b ../recv.zeek >recv.out"
# @TEST-EXEC: btest-bg-run send "sleep 2; zeek -b ../send.zeek >send.out"
#
# @TEST-EXEC: btest-bg-wait 45
# @TEST-EXEC: btest-diff recv/recv.out
# @TEST-EXEC: btest-diff send/send.out
#

# @TEST-START-FILE send.zeek

redef exit_only_after_terminate = T;

global md5_valid: event(label: string, h: opaque of md5) &is_used;
global md5_share: event(label: string, h: Broker::Data) &is_used;
global sha256_share: event(label: string, h: Broker::Data) &is_used;
global sha512_share: event(label: string, h: Broker::Data) &is_used;
global done: event(msg: string) &is_used;

function le32(n: count): string
	{
	return fmt("%02x%02x%02x%02x", n % 256, (n / 256) % 256, (n / 65536) % 256, (n / 16777216) % 256);
	}

function zeros(n: count): string
	{
	local rval = "";
	local i = 0;

	while ( i < n )
		{
		rval += "00";
		++i;
		}

	return rval;
	}

function hash_state(type_name: string, prefix_len: count, num: count, suffix_len: count): any
	{
	local state = hexstr_to_bytestring(zeros(prefix_len) + le32(num) + zeros(suffix_len));

	local inner: vector of any;
	inner[0] = T;
	inner[1] = state;

	local outer: vector of any;
	outer[0] = type_name;
	outer[1] = inner;

	return outer;
	}

function md5_state(num: count): Broker::Data
	{
	# OpenSSL 3 MD5_CTX: num follows A,B,C,D,Nl,Nh,data[16].
	return Broker::__data(hash_state("MD5Val", 88, num, 0));
	}

function sha256_state(num: count): Broker::Data
	{
	# OpenSSL 3 SHA256_CTX: num follows h[8],Nl,Nh,data[16], then md_len follows num.
	return Broker::__data(hash_state("SHA256Val", 104, num, 4));
	}

function sha512_state(num: count): Broker::Data
	{
	# OpenSSL 3 SHA512_CTX: num follows h[8],Nl,Nh,u; md_len follows num.
	return Broker::__data(hash_state("SHA512Val", 208, num, 4));
	}

event terminate_later()
	{
	terminate();
	}

event zeek_init()
	{
	Broker::peer("127.0.0.1", to_port(getenv("BROKER_PORT")));
	}

event Broker::peer_added(endpoint: Broker::EndpointInfo, msg: string)
	{
	print "sender connected";

	local h = md5_hash_init();
	md5_hash_update(h, "valid");
	Broker::publish("zeek/hash", Broker::make_event(md5_valid, "valid-md5", h));

	Broker::publish("zeek/hash", Broker::make_event(md5_share, "md5-num-block", md5_state(64)));
	Broker::publish("zeek/hash", Broker::make_event(md5_share, "md5-num-over-block", md5_state(65)));
	Broker::publish("zeek/hash", Broker::make_event(md5_share, "md5-num-report", md5_state(100)));
	Broker::publish("zeek/hash", Broker::make_event(sha256_share, "sha256-num-over-block", sha256_state(65)));
	Broker::publish("zeek/hash", Broker::make_event(sha512_share, "sha512-num-block", sha512_state(128)));
	Broker::publish("zeek/hash", Broker::make_event(sha512_share, "sha512-num-over-block", sha512_state(129)));
	Broker::publish("zeek/hash", Broker::make_event(done, "sent"));

	schedule 1sec { terminate_later() };
	}

# @TEST-END-FILE


# @TEST-START-FILE recv.zeek

redef exit_only_after_terminate = T;

global accepted_invalid = 0;

global md5_valid: event(label: string, h: opaque of md5) &is_used;
global md5_share: event(label: string, h: opaque of md5) &is_used;
global sha256_share: event(label: string, h: opaque of sha256) &is_used;
global sha512_share: event(label: string, h: opaque of sha512) &is_used;
global done: event(msg: string) &is_used;

event zeek_init()
	{
	Broker::subscribe("zeek/hash");
	Broker::listen("127.0.0.1", to_port(getenv("BROKER_PORT")));
	}

event md5_valid(label: string, h: opaque of md5)
	{
	md5_hash_update(h, "-control");
	print fmt("receiver valid md5: %s %s", label, md5_hash_finish(h));
	}

event md5_share(label: string, h: opaque of md5)
	{
	++accepted_invalid;
	print fmt("receiver accepted invalid %s", label);
	}

event sha256_share(label: string, h: opaque of sha256)
	{
	++accepted_invalid;
	print fmt("receiver accepted invalid %s", label);
	}

event sha512_share(label: string, h: opaque of sha512)
	{
	++accepted_invalid;
	print fmt("receiver accepted invalid %s", label);
	}

event done(msg: string)
	{
	print fmt("receiver done: %s", msg);
	print fmt("accepted invalid hash opaques: %d", accepted_invalid);
	terminate();
	}

# @TEST-END-FILE
