// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";

// assumes nothing; ensures [compliance_pubkey_x, compliance_pubkey_y] = [compliance_pubkey_x_in, compliance_pubkey_y_in] is a point of prime order n, not the identity.
template ComplianceKey() {
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;

    component key = SubgroupPoint();
    key.p[0] <== compliance_pubkey_x_in;
    key.p[1] <== compliance_pubkey_y_in;
    key.eighth <== compliance_pk_eighth;
    compliance_pubkey_x <== key.out[0];
    compliance_pubkey_y <== key.out[1];
}
