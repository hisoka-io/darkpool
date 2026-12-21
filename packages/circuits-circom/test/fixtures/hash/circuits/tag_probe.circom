// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "../../../../circuits/lib/tags.circom";

// assumes nothing; ensures out lists every function of tags.circom in declaration order.
template TagProbe() {
    signal output out[23];
    out[0] <== tagCore();
    out[1] <== tagLeaf();
    out[2] <== tagOwner();
    out[3] <== tagHandle();
    out[4] <== tagOwnerAccount();
    out[5] <== tagNf();
    out[6] <== tagPsi();
    out[7] <== tagEnc();
    out[8] <== tagEncCore();
    out[9] <== tagWrap();
    out[10] <== tagRule();
    out[11] <== tagMsgWithdraw();
    out[12] <== tagMsgTransfer();
    out[13] <== tagMsgJoin();
    out[14] <== tagMsgSplit();
    out[15] <== tagKsAccount();
    out[16] <== tagKsKey();
    out[17] <== tagKsRecovery();
    out[18] <== tagKsLeaf();
    out[19] <== tagMsgKeystore();
    out[20] <== tagSwapLeg();
    out[21] <== tagMsgSwapSide();
    out[22] <== schnorrDomain();
}
