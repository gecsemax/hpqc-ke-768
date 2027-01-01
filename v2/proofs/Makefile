all: tamarin easycrypt
tamarin:
	mkdir -p logs
	tamarin-prover --prove --auto-sources hpqc_v2_handshake.spthy | tee logs/tamarin_handshake.log
	tamarin-prover --prove hpqc_v2_keyupdate.spthy | tee logs/tamarin_keyupdate.log
	tamarin-prover --prove hpqc_v2_counter.spthy | tee logs/tamarin_counter.log
easycrypt:
	easycrypt compile -p Z3 hpqc_v2_combiner.ec
.PHONY: all tamarin easycrypt
