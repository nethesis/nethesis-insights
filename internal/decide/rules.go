// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

// Package decide is the pure half of the Decisions API handoff: the written
// review rules, the request body, the response parse and the cost formula.
// No I/O, no clock.
package decide

import _ "embed"

// RulesVersion stamps every stored decision with the rules text it was made
// under. Bump it by hand whenever rules.md changes; the test pins the file's
// hash so forgetting fails the build.
const RulesVersion = "r8"

// Rules is rules.md verbatim.
//
//go:embed rules.md
var Rules string

const rulesSHA256 = "c0898df84afbf7007f2484c3b04e21d55d5c0ea4cb76bd49d10c1423195b3b2f"
