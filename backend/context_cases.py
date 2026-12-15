"""Frozen expert-authored synthetic triage labels. Never send codes or labels to Ollama.

Columns: history, inventory, session, account audit, endpoint observation.
+ familiar / - concerning / 0 inconclusive / . missing / x disagreeing inventory.
Every scenario has the same failure cadence, identity and event IDs.
"""

DEVELOPMENT = {
    "benign": "+++++ ++0+. +.+++ 0++0+ ++.+0 +++-+ .+++. +0.++",
    "ambiguous": "..... +-.00 0x+0- --++0 .0+.. -00+. +0--+ 0.0.0",
    "suspicious": "----- --0-. -.--- 0--0- --.-0 ---+- .---. -0.--",
}
HELD_OUT = {
    "benign": "++++. +++0+ +0+++ .++++ 0++++ ++00+ 0+.++ ++.+. +.++0 -++++ +-+++ ++-++",
    "ambiguous": "00... .-0+0 +0.0- 0x0.. .0-.. 0+0-. ++--. -+0+- 00.0+ --.++ +x0.- .+.-.",
    "suspicious": "----. ---0- -0--- .---- 0---- --00- 0-.-- --.-. -.--0 +---- -+--- --+--",
}

