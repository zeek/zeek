
refine connection DCE_RPC_Conn += {
	%member{
		using ContextCallId = std::pair<uint16_t, uint32_t>;
		std::map<ContextCallId, uint16_t> context_call_id_opnum_map;
		uint64 fid;
	%}

	%init{
		fid = 0;
	%}

	function set_file_id(fid_in: uint64): bool
		%{
		fid = fid_in;
		return true;
		%}

	# Return the opnum for the (context_id, call_id) tuple and delete it from the map. Returns 0xFFFF if unknown.
	function pop_context_call_id_opnum(context_id: uint16, call_id: uint32): uint16
		%{
		auto it = context_call_id_opnum_map.find({context_id, call_id});
		if ( it == context_call_id_opnum_map.end() )
			{
			std::string addl = zeek::util::fmt("context_id=%" PRIu16 " call_id=%" PRIu32, context_id, call_id);
			zeek_analyzer()->Weird("dce_rpc_missing_opnum", addl.c_str());

			// Becomes unknown-65535 in the dce_rpc.log
			return 0xFFFF;
			}

		uint16_t opnum = it->second;
		context_call_id_opnum_map.erase(it);

		return opnum;
		%}

	# Set the opnum for the context_id, call_id tuple.
	function set_context_call_id_opnum(context_id: uint16, call_id: uint32, opnum: uint16): bool
		%{
		if ( zeek::BifConst::DCE_RPC::max_opnum_map_size > 0 && context_call_id_opnum_map.size() >= zeek::BifConst::DCE_RPC::max_opnum_map_size )
			{
			zeek_analyzer()->LimitReachedWeird("dce_rpc_max_opnum_map_size_exceeded",
			                                    context_call_id_opnum_map.size(),
			                                    zeek::BifConst::DCE_RPC::max_opnum_map_size);
			context_call_id_opnum_map.clear();
			}

		context_call_id_opnum_map[{context_id, call_id}] = opnum;
		return true;
		%}

	function proc_dce_rpc_pdu(pdu: DCE_RPC_PDU): bool
		%{
		// If a whole pdu message parsed ok, let's confirm the protocol
		zeek_analyzer()->AnalyzerConfirmation();
		return true;
		%}

	function proc_dce_rpc_message(header: DCE_RPC_Header): bool
		%{
		if ( dce_rpc_message )
			{
			zeek::BifEvent::enqueue_dce_rpc_message(zeek_analyzer(),
			                                  zeek_analyzer()->Conn(),
			                                  ${header.is_orig},
			                                  fid,
			                                  ${header.PTYPE},
			                                  zeek::BifType::Enum::DCE_RPC::PType->GetEnumVal(${header.PTYPE}));
			}
		return true;
		%}

	function process_dce_rpc_bind(req: ContextRequest): bool
		%{
		if ( dce_rpc_bind )
			{
			zeek::BifEvent::enqueue_dce_rpc_bind(zeek_analyzer(),
			                               zeek_analyzer()->Conn(),
			                               fid,
			                               ${req.id},
			                               to_stringval(${req.abstract_syntax.uuid}),
			                               ${req.abstract_syntax.ver_major},
			                               ${req.abstract_syntax.ver_minor});
			}

		return true;
		%}

	function process_dce_rpc_alter_context(req: ContextRequest): bool
		%{
		if ( dce_rpc_alter_context )
			{
			zeek::BifEvent::enqueue_dce_rpc_alter_context(zeek_analyzer(),
			                                        zeek_analyzer()->Conn(),
			                                        fid,
			                                        ${req.id},
			                                        to_stringval(${req.abstract_syntax.uuid}),
			                                        ${req.abstract_syntax.ver_major},
			                                        ${req.abstract_syntax.ver_minor});
			}

		return true;
		%}

	function process_dce_rpc_bind_ack(bind: DCE_RPC_Bind_Ack): bool
		%{
		if ( dce_rpc_bind_ack )
			{
			zeek::StringValPtr sec_addr;

			// Remove the null from the end of the string if it's there.
			if ( ${bind.sec_addr}.length() > 0 &&
			     *(${bind.sec_addr}.begin() + ${bind.sec_addr}.length() - 1) == 0 )
				sec_addr = zeek::make_intrusive<zeek::StringVal>(${bind.sec_addr}.length()-1, reinterpret_cast<const char*>(${bind.sec_addr}.begin()));
			else
				sec_addr = zeek::make_intrusive<zeek::StringVal>(${bind.sec_addr}.length(), reinterpret_cast<const char*>(${bind.sec_addr}.begin()));

			zeek::BifEvent::enqueue_dce_rpc_bind_ack(zeek_analyzer(),
			                                   zeek_analyzer()->Conn(),
			                                   fid,
			                                   std::move(sec_addr));
			}
		return true;
		%}

	function process_dce_rpc_alter_context_resp(bind: DCE_RPC_AlterContext_Resp): bool
		%{
		if ( dce_rpc_alter_context_resp )
			{
			zeek::BifEvent::enqueue_dce_rpc_alter_context_resp(zeek_analyzer(),
			                                             zeek_analyzer()->Conn(),
			                                             fid);
			}
		return true;
		%}

	function process_dce_rpc_request(req: DCE_RPC_Request): bool
		%{
		uint16_t context_id = ${req.request_header.context_id};
		uint32_t call_id = ${req.request_header.h.call_id};
		int opnum = ${req.request_header.opnum};

		if ( dce_rpc_request )
			{
			zeek::BifEvent::enqueue_dce_rpc_request(zeek_analyzer(),
			                                  zeek_analyzer()->Conn(),
			                                  fid,
			                                  context_id,
			                                  opnum,
			                                  ${req.stub}.length());
			}

		if ( dce_rpc_request_stub )
			zeek::BifEvent::enqueue_dce_rpc_request_stub(zeek_analyzer(),
			                                  zeek_analyzer()->Conn(),
			                                  fid,
			                                  context_id,
			                                  opnum,
			                                  binpac::to_stringval(${req.stub}));

		set_context_call_id_opnum(context_id, call_id, opnum);
		return true;
		%}

	function process_dce_rpc_response(resp: DCE_RPC_Response): bool
		%{
		uint16_t context_id = ${resp.response_header.context_id};
		uint32_t call_id = ${resp.response_header.h.call_id};
		uint16_t opnum = pop_context_call_id_opnum(context_id, call_id);

		if ( dce_rpc_response )
			{
			zeek::BifEvent::enqueue_dce_rpc_response(zeek_analyzer(),
			                                   zeek_analyzer()->Conn(),
			                                   fid,
			                                   context_id,
			                                   opnum,
			                                   ${resp.stub}.length());
			}

		if ( dce_rpc_response_stub )
			zeek::BifEvent::enqueue_dce_rpc_response_stub(zeek_analyzer(),
			                                   zeek_analyzer()->Conn(),
			                                   fid,
			                                   context_id,
			                                   opnum,
			                                   binpac::to_stringval(${resp.stub}));

		return true;
		%}

	function process_dce_rpc_fault(fault: DCE_RPC_Fault): bool
		%{
		uint16_t context_id = ${fault.fault_header.context_id};
		uint32_t call_id = ${fault.fault_header.h.call_id};
		uint16_t opnum = pop_context_call_id_opnum(context_id, call_id);
		uint32_t status = ${fault.fault_header.status};

		if ( status != 0 && ${fault.stub}.length() > 0)
			{
			// According to the spec:
			//  If a non-zero value is present, no stub data is allowed.
			std::string addl = zeek::util::fmt("status=0x%" PRIx32 " length=%d", status, ${fault.stub}.length());
			zeek_analyzer()->Weird("dce_rpc_fault_status_and_stub", addl.c_str());
			}

		if ( dce_rpc_fault )
			{
			zeek::BifEvent::enqueue_dce_rpc_fault(zeek_analyzer(),
			                                      zeek_analyzer()->Conn(),
			                                      fid,
			                                      context_id,
			                                      opnum,
			                                      status,
			                                      ${fault.stub}.length());
			}

		if ( dce_rpc_fault_stub )
			{
			zeek::BifEvent::enqueue_dce_rpc_fault_stub(zeek_analyzer(),
			                                           zeek_analyzer()->Conn(),
			                                           fid,
			                                           context_id,
			                                           opnum,
			                                           status,
			                                           binpac::to_stringval(${fault.stub}));
			}

		return true;
		%}
};

refine typeattr DCE_RPC_PDU += &let {
	proc = $context.connection.proc_dce_rpc_pdu(this);
}

refine typeattr DCE_RPC_Header += &let {
	proc = $context.connection.proc_dce_rpc_message(this);
};

refine typeattr ContextRequest += &let {
	proc = case ptype of {
		DCE_RPC_BIND          -> $context.connection.process_dce_rpc_bind(this);
		DCE_RPC_ALTER_CONTEXT -> $context.connection.process_dce_rpc_alter_context(this);
	};
};

refine typeattr DCE_RPC_Bind_Ack += &let {
	proc = $context.connection.process_dce_rpc_bind_ack(this);
};

refine typeattr DCE_RPC_AlterContext_Resp += &let {
	proc = $context.connection.process_dce_rpc_alter_context_resp(this);
};

refine typeattr DCE_RPC_Request += &let {
	proc = $context.connection.process_dce_rpc_request(this);
};

refine typeattr DCE_RPC_Response += &let {
	proc = $context.connection.process_dce_rpc_response(this);
};

refine typeattr DCE_RPC_Fault += &let {
	proc = $context.connection.process_dce_rpc_fault(this);
};
