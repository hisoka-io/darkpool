// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

// Capacity-word domain tags: the first 8 bytes of keccak256 of the label in each line, each below 2^64.
function tagCore() { return 0xa9d4f7b128b7a98a; } // "hisoka.howl.core"
function tagLeaf() { return 0x450c025ae6a1c343; } // "hisoka.howl.leaf"
function tagOwner() { return 0x665812e0bacdba9a; } // "hisoka.howl.owner"
function tagHandle() { return 0x4577f17b553a6373; } // "hisoka.howl.owner.handle"
function tagOwnerAccount() { return 0x1872ffb67dc742d1; } // "hisoka.howl.owner.account"
function tagNf() { return 0xf70de79c250c01e8; } // "hisoka.howl.nf"
function tagPsi() { return 0x210fd2280b370d7e; } // "hisoka.howl.psi"
function tagEnc() { return 0x92ce6d9c6c1cfd4a; } // "hisoka.howl.enc"
function tagEncCore() { return 0xde4becf84a2bbd78; } // "hisoka.howl.enc.core"
function tagWrap() { return 0xca6ffa3c88fc3286; } // "hisoka.howl.wrap"
function tagRule() { return 0x615ec4df74acccdd; } // "hisoka.howl.rule"
function tagMsgWithdraw() { return 0x313f6ed0970287c4; } // "hisoka.howl.msg.withdraw"
function tagMsgTransfer() { return 0x27393155388e0b0f; } // "hisoka.howl.msg.transfer"
function tagMsgJoin() { return 0x8743ab6d1ae821ba; } // "hisoka.howl.msg.join"
function tagMsgSplit() { return 0xca3ae47ef40f9257; } // "hisoka.howl.msg.split"
function tagKsAccount() { return 0xd926b887a7deee12; } // "hisoka.keystore.account"
function tagKsKey() { return 0xf84bee3bae687162; } // "hisoka.keystore.key"
function tagKsRecovery() { return 0x8661e8681e71af35; } // "hisoka.keystore.recovery"
function tagKsLeaf() { return 0x37b307f3a336d4d7; } // "hisoka.keystore.leaf"
function tagMsgKeystore() { return 0x1a54c96f63ad84e3; } // "hisoka.keystore.msg"
function tagSwapLeg() { return 0xe097b4267f60e501; } // "hisoka.howl.swap.leg"
function tagMsgSwapSide() { return 0xace46c4a768ee045; } // "hisoka.howl.msg.swap.side"

// Schnorr challenge domain, a hash input word rather than a tag: keccak256("hisoka.frost.grumpkin") reduced mod the BN254 scalar field order.
function schnorrDomain() { return 0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932; }
