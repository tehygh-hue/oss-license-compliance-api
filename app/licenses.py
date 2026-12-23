"""SPDX license classification, expression evaluation, policy verdicts and risk scoring.

Pure Python, no I/O: every decision the API makes about a license list is produced here so
that the score is deterministic and auditable.

Pipeline for one package
------------------------
1. ``evaluate_declared_licenses(raw_list)`` parses SPDX expressions (``OR`` / ``AND`` /
   ``WITH <exception>``, parentheses) into:
     * ``spdx_licenses``          — every canonical license identifier declared
     * ``selected_spdx_licenses`` — the identifiers that actually apply after electing the
                                    least restrictive branch of every ``OR``
     * ``effective_category``     — one of the six categories below
     * ``effective_license``      — the elected license expression (e.g. ``MIT``)
2. ``score_licenses(evaluation, policy, deprecated)`` turns that into a 0–100
   ``license_risk_score``, a ``risk_band``, a ``commercial_safe`` verdict for the chosen
   policy, ``obligations[]`` and ``reasons[]``.

Categories
----------
PERMISSIVE · WEAK_COPYLEFT · STRONG_COPYLEFT · NETWORK_COPYLEFT ·
PROPRIETARY_SOURCE_AVAILABLE · UNKNOWN

Scoring model
-------------
``license_risk_score = clamp(0, 100, base_category_risk + policy_modifier
                                   + deprecated_penalty + multi_license_penalty)``

* ``base_category_risk``  PERMISSIVE 0 · WEAK_COPYLEFT 30 · STRONG_COPYLEFT 55 ·
  NETWORK_COPYLEFT 85 · PROPRIETARY_SOURCE_AVAILABLE 70 · UNKNOWN 50
* ``policy_modifier``     see ``POLICY_MODIFIERS``
* ``deprecated_penalty``  15 when the version is marked deprecated / unlisted / yanked
* ``multi_license_penalty`` 5 when more than one license term applies together (AND)

``risk_band``: critical 80–100 · high 60–79 · medium 40–59 · low 20–39 · minimal 0–19.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# --------------------------------------------------------------------------- #
# Categories
# --------------------------------------------------------------------------- #
PERMISSIVE = "PERMISSIVE"
WEAK_COPYLEFT = "WEAK_COPYLEFT"
STRONG_COPYLEFT = "STRONG_COPYLEFT"
NETWORK_COPYLEFT = "NETWORK_COPYLEFT"
PROPRIETARY_SOURCE_AVAILABLE = "PROPRIETARY_SOURCE_AVAILABLE"
UNKNOWN = "UNKNOWN"

CATEGORIES = (
    PERMISSIVE,
    WEAK_COPYLEFT,
    STRONG_COPYLEFT,
    NETWORK_COPYLEFT,
    PROPRIETARY_SOURCE_AVAILABLE,
    UNKNOWN,
)

CATEGORY_DESCRIPTIONS = {
    PERMISSIVE: (
        "Permissive (MIT, Apache-2.0, BSD, ISC, ...): free commercial use with attribution / "
        "license-notice obligations only."
    ),
    WEAK_COPYLEFT: (
        "Weak, file- or library-level copyleft (LGPL, MPL, EPL, CDDL): modifications to the licensed "
        "files must be shared and the license kept; linking into proprietary code is generally allowed."
    ),
    STRONG_COPYLEFT: (
        "Strong copyleft (GPL, EUPL, OSL): distributing a derivative work requires licensing it under "
        "the same license and providing the complete corresponding source."
    ),
    NETWORK_COPYLEFT: (
        "Network copyleft / service source-available (AGPL, SSPL, RPL): obligations trigger when users "
        "interact with the software over a network."
    ),
    PROPRIETARY_SOURCE_AVAILABLE: (
        "Source-available / proprietary-restricted (BUSL, Elastic, Commons Clause, PolyForm, CC-BY-NC, "
        "UNLICENSED): production or commercial use needs a license from the rights holder."
    ),
    UNKNOWN: (
        "License missing, non-standard or not mapped to a known SPDX identifier: manual legal review "
        "required before use."
    ),
}

# Lower rank = less restrictive. Used to elect the alternative of an OR expression and to
# pick the worst term of an AND expression (higher rank wins).
RISK_RANK = {
    PERMISSIVE: 0,
    WEAK_COPYLEFT: 1,
    STRONG_COPYLEFT: 2,
    PROPRIETARY_SOURCE_AVAILABLE: 3,
    NETWORK_COPYLEFT: 4,
    UNKNOWN: 5,
}

BASE_CATEGORY_RISK = {
    PERMISSIVE: 0,
    WEAK_COPYLEFT: 30,
    STRONG_COPYLEFT: 55,
    NETWORK_COPYLEFT: 85,
    PROPRIETARY_SOURCE_AVAILABLE: 70,
    UNKNOWN: 50,
}

DEPRECATED_PENALTY = 15
MULTI_LICENSE_PENALTY = 5

POLICIES = ("commercial_saas", "permissive_only", "internal_only")

POLICY_DESCRIPTIONS = {
    "commercial_saas": (
        "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft "
        "licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), "
        "source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe."
    ),
    "permissive_only": (
        "Only permissive licenses (MIT, Apache-2.0, BSD, ISC, ...) are accepted. Any copyleft, "
        "source-available or unknown license is a violation."
    ),
    "internal_only": (
        "Internal use only — nothing is distributed to third parties. Copyleft obligations are not "
        "triggered by internal use; network copyleft (AGPL/SSPL), source-available and unknown licenses "
        "are still flagged."
    ),
}

# Categories that are acceptable under each policy (commercial_safe == True).
POLICY_SAFE_CATEGORIES = {
    "commercial_saas": (PERMISSIVE, WEAK_COPYLEFT),
    "permissive_only": (PERMISSIVE,),
    "internal_only": (PERMISSIVE, WEAK_COPYLEFT, STRONG_COPYLEFT),
}

# Score modifier applied to the base category risk, per policy.
POLICY_MODIFIERS = {
    "commercial_saas": {
        PERMISSIVE: 0,
        WEAK_COPYLEFT: 10,
        STRONG_COPYLEFT: 10,
        NETWORK_COPYLEFT: 10,
        PROPRIETARY_SOURCE_AVAILABLE: 10,
        UNKNOWN: 15,
    },
    "permissive_only": {
        PERMISSIVE: 0,
        WEAK_COPYLEFT: 30,
        STRONG_COPYLEFT: 35,
        NETWORK_COPYLEFT: 15,
        PROPRIETARY_SOURCE_AVAILABLE: 30,
        UNKNOWN: 35,
    },
    "internal_only": {
        PERMISSIVE: 0,
        WEAK_COPYLEFT: -15,
        STRONG_COPYLEFT: -20,
        NETWORK_COPYLEFT: 10,
        PROPRIETARY_SOURCE_AVAILABLE: 15,
        UNKNOWN: 20,
    },
}

# Default CI gate categories = categories that are NOT commercially safe under the policy.
DEFAULT_FAIL_CATEGORIES = {
    policy: [c for c in CATEGORIES if c not in POLICY_SAFE_CATEGORIES[policy]]
    for policy in POLICIES
}

RISK_BANDS = {
    "critical": "80-100",
    "high": "60-79",
    "medium": "40-59",
    "low": "20-39",
    "minimal": "0-19",
}

SCORING_MODEL = {
    "formula": (
        "license_risk_score = clamp(0, 100, base_category_risk + policy_modifier "
        "+ deprecated_penalty + multi_license_penalty)"
    ),
    "base_category_risk": dict(BASE_CATEGORY_RISK),
    "policy_modifier": {p: dict(m) for p, m in POLICY_MODIFIERS.items()},
    "deprecated_penalty": DEPRECATED_PENALTY,
    "multi_license_penalty": MULTI_LICENSE_PENALTY,
    "risk_bands": dict(RISK_BANDS),
    "commercial_safe_categories": {p: list(c) for p, c in POLICY_SAFE_CATEGORIES.items()},
    "default_fail_on_categories": {p: list(c) for p, c in DEFAULT_FAIL_CATEGORIES.items()},
    "category_definitions": dict(CATEGORY_DESCRIPTIONS),
    "expression_rules": {
        "OR": "Elect the least restrictive alternative (e.g. 'GPL-3.0-or-later OR MIT' -> MIT -> PERMISSIVE).",
        "AND": "All terms apply; the most restrictive category wins and obligations combine.",
        "WITH": "Recognised linking exceptions (Classpath, GCC, Font, LLVM, ...) relax the base license.",
        "multiple_entries": "Multiple license entries in registry metadata are combined as AND (conservative).",
    },
}

# --------------------------------------------------------------------------- #
# SPDX identifier table: canonical id -> category
# --------------------------------------------------------------------------- #
_SPDX_TABLE: dict[str, str] = {
    # ---- permissive ----
    "MIT": PERMISSIVE,
    "MIT-0": PERMISSIVE,
    "MIT-CMU": PERMISSIVE,
    "MIT-Modern-Variant": PERMISSIVE,
    "MIT-advertising": PERMISSIVE,
    "MIT-open-group": PERMISSIVE,
    "MIT-Machinima": PERMISSIVE,
    "ISC": PERMISSIVE,
    "0BSD": PERMISSIVE,
    "BSD-2-Clause": PERMISSIVE,
    "BSD-3-Clause": PERMISSIVE,
    "BSD-3-Clause-Clear": PERMISSIVE,
    "BSD-3-Clause-Attribution": PERMISSIVE,
    "BSD-2-Clause-Patent": PERMISSIVE,
    "BSD-4-Clause": PERMISSIVE,
    "Apache-1.1": PERMISSIVE,
    "Apache-2.0": PERMISSIVE,
    "Unlicense": PERMISSIVE,
    "CC0-1.0": PERMISSIVE,
    "WTFPL": PERMISSIVE,
    "CC-BY-2.5": PERMISSIVE,
    "CC-BY-3.0": PERMISSIVE,
    "CC-BY-4.0": PERMISSIVE,
    "Zlib": PERMISSIVE,
    "zlib-acknowledgement": PERMISSIVE,
    "libpng": PERMISSIVE,
    "libpng-2.0": PERMISSIVE,
    "BSL-1.0": PERMISSIVE,  # Boost Software License 1.0
    "Python-2.0": PERMISSIVE,
    "Python-2.0.1": PERMISSIVE,
    "PSF-2.0": PERMISSIVE,
    "Artistic-1.0": PERMISSIVE,
    "Artistic-1.0-Perl": PERMISSIVE,
    "Artistic-1.0-cl8": PERMISSIVE,
    "Artistic-2.0": PERMISSIVE,
    "AFL-2.1": PERMISSIVE,
    "AFL-3.0": PERMISSIVE,
    "PostgreSQL": PERMISSIVE,
    "BlueOak-1.0.0": PERMISSIVE,
    "NCSA": PERMISSIVE,
    "X11": PERMISSIVE,
    "curl": PERMISSIVE,
    "OpenSSL": PERMISSIVE,
    "SSLeay": PERMISSIVE,
    "Fair": PERMISSIVE,
    "GLWTPL": PERMISSIVE,
    "NAIST-2003": PERMISSIVE,
    "HPND": PERMISSIVE,
    "Unicode-DFS-2016": PERMISSIVE,
    "Unicode-3.0": PERMISSIVE,
    "ICU": PERMISSIVE,
    "IBM-pibs": PERMISSIVE,
    "JSON": PERMISSIVE,
    "MulanPSL-2.0": PERMISSIVE,
    "OFL-1.0": PERMISSIVE,
    "OFL-1.1": PERMISSIVE,
    "Ubuntu-font-1.0": PERMISSIVE,
    "MS-PL": PERMISSIVE,
    "TCL": PERMISSIVE,
    "SMLNJ": PERMISSIVE,
    "Latex2e": PERMISSIVE,
    "CECILL-B": PERMISSIVE,
    # ---- weak copyleft ----
    "LGPL-2.0-only": WEAK_COPYLEFT,
    "LGPL-2.0-or-later": WEAK_COPYLEFT,
    "LGPL-2.1-only": WEAK_COPYLEFT,
    "LGPL-2.1-or-later": WEAK_COPYLEFT,
    "LGPL-3.0-only": WEAK_COPYLEFT,
    "LGPL-3.0-or-later": WEAK_COPYLEFT,
    "LGPL-2.0": WEAK_COPYLEFT,
    "LGPL-2.1": WEAK_COPYLEFT,
    "LGPL-3.0": WEAK_COPYLEFT,
    "MPL-1.0": WEAK_COPYLEFT,
    "MPL-1.1": WEAK_COPYLEFT,
    "MPL-2.0": WEAK_COPYLEFT,
    "MPL-2.0-no-copyleft-exception": WEAK_COPYLEFT,
    "EPL-1.0": WEAK_COPYLEFT,
    "EPL-2.0": WEAK_COPYLEFT,
    "CDDL-1.0": WEAK_COPYLEFT,
    "CDDL-1.1": WEAK_COPYLEFT,
    "CPL-1.0": WEAK_COPYLEFT,
    "IPL-1.0": WEAK_COPYLEFT,
    "SPL-1.0": WEAK_COPYLEFT,
    "MS-RL": WEAK_COPYLEFT,
    "CECILL-C": WEAK_COPYLEFT,
    "LPPL-1.3c": WEAK_COPYLEFT,
    "GPL-2.0-with-classpath-exception": WEAK_COPYLEFT,
    "GPL-2.0-with-autoconf-exception": WEAK_COPYLEFT,
    "GPL-2.0-with-font-exception": WEAK_COPYLEFT,
    "GPL-2.0-with-bison-exception": WEAK_COPYLEFT,
    "GPL-3.0-with-GCC-exception": WEAK_COPYLEFT,
    "GPL-3.0-with-autoconf-exception": WEAK_COPYLEFT,
    # ---- strong copyleft ----
    "GPL-1.0-only": STRONG_COPYLEFT,
    "GPL-1.0-or-later": STRONG_COPYLEFT,
    "GPL-2.0-only": STRONG_COPYLEFT,
    "GPL-2.0-or-later": STRONG_COPYLEFT,
    "GPL-3.0-only": STRONG_COPYLEFT,
    "GPL-3.0-or-later": STRONG_COPYLEFT,
    "GPL-2.0": STRONG_COPYLEFT,
    "GPL-3.0": STRONG_COPYLEFT,
    "EUPL-1.1": STRONG_COPYLEFT,
    "EUPL-1.2": STRONG_COPYLEFT,
    "OSL-1.0": STRONG_COPYLEFT,
    "OSL-2.1": STRONG_COPYLEFT,
    "OSL-3.0": STRONG_COPYLEFT,
    "CECILL-1.1": STRONG_COPYLEFT,
    "CECILL-2.0": STRONG_COPYLEFT,
    "CECILL-2.1": STRONG_COPYLEFT,
    "Sleepycat": STRONG_COPYLEFT,
    "APSL-2.0": STRONG_COPYLEFT,
    "CC-BY-SA-2.0": STRONG_COPYLEFT,
    "CC-BY-SA-2.1": STRONG_COPYLEFT,
    "CC-BY-SA-2.5": STRONG_COPYLEFT,
    "CC-BY-SA-3.0": STRONG_COPYLEFT,
    "CC-BY-SA-4.0": STRONG_COPYLEFT,
    # ---- network copyleft / service source-available ----
    "AGPL-1.0-only": NETWORK_COPYLEFT,
    "AGPL-1.0-or-later": NETWORK_COPYLEFT,
    "AGPL-3.0-only": NETWORK_COPYLEFT,
    "AGPL-3.0-or-later": NETWORK_COPYLEFT,
    "AGPL-3.0": NETWORK_COPYLEFT,
    "SSPL-1.0": NETWORK_COPYLEFT,
    "SSPL-1.1": NETWORK_COPYLEFT,
    "RPL-1.1": NETWORK_COPYLEFT,
    "RPL-1.5": NETWORK_COPYLEFT,
    "CPAL-1.0": NETWORK_COPYLEFT,
    # ---- proprietary / source-available ----
    "BUSL-1.0": PROPRIETARY_SOURCE_AVAILABLE,
    "BUSL-1.1": PROPRIETARY_SOURCE_AVAILABLE,
    "Elastic-1.0": PROPRIETARY_SOURCE_AVAILABLE,
    "Elastic-2.0": PROPRIETARY_SOURCE_AVAILABLE,
    "Commons-Clause": PROPRIETARY_SOURCE_AVAILABLE,
    "PolyForm-Noncommercial-1.0.0": PROPRIETARY_SOURCE_AVAILABLE,
    "PolyForm-Small-Business-1.0.0": PROPRIETARY_SOURCE_AVAILABLE,
    "PolyForm-Internal-Use-1.0.0": PROPRIETARY_SOURCE_AVAILABLE,
    "PolyForm-Strict-1.0.0": PROPRIETARY_SOURCE_AVAILABLE,
    "PolyForm-Perimeter-1.0.0": PROPRIETARY_SOURCE_AVAILABLE,
    "FSL-1.0-MIT": PROPRIETARY_SOURCE_AVAILABLE,
    "FSL-1.0-ALv2": PROPRIETARY_SOURCE_AVAILABLE,
    "FSL-1.1-MIT": PROPRIETARY_SOURCE_AVAILABLE,
    "FSL-1.1-ALv2": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-2.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-2.5": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-3.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-4.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-SA-3.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-SA-4.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-NC-ND-4.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-ND-3.0": PROPRIETARY_SOURCE_AVAILABLE,
    "CC-BY-ND-4.0": PROPRIETARY_SOURCE_AVAILABLE,
    "RSALv2": PROPRIETARY_SOURCE_AVAILABLE,
    "RSAL-2.0": PROPRIETARY_SOURCE_AVAILABLE,
    "Proprietary": PROPRIETARY_SOURCE_AVAILABLE,
    "Commercial": PROPRIETARY_SOURCE_AVAILABLE,
    "UNLICENSED": PROPRIETARY_SOURCE_AVAILABLE,
}

# Free-form aliases seen in registry metadata (npm "license", PyPI classifier labels, ...).
_ALIASES: dict[str, str] = {
    # MIT family
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit/x11": "MIT",
    "expat": "MIT",
    "mit or apache": "MIT",
    # Apache family
    "apache": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache 2.0 license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "apache v2": "Apache-2.0",
    # BSD family
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "bsd-2-clause license": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "new bsd": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "2-clause bsd": "BSD-2-Clause",
    # ISC / others
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "public domain": "Unlicense",
    "cc0": "CC0-1.0",
    "cc0 1.0": "CC0-1.0",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    "wtfpl": "WTFPL",
    "zlib/libpng license": "Zlib",
    "python software foundation license": "PSF-2.0",
    "psf license": "PSF-2.0",
    "the python software foundation license": "PSF-2.0",
    "artistic license": "Artistic-2.0",
    "artistic license 2.0": "Artistic-2.0",
    "boost software license 1.0": "BSL-1.0",
    "boost": "BSL-1.0",
    "openssl license": "OpenSSL",
    # GPL / LGPL / AGPL families (bare names are resolved to the common SPDX id)
    "gpl": "GPL-2.0-or-later",
    "gnu gpl": "GPL-2.0-or-later",
    "gnu general public license": "GPL-2.0-or-later",
    "gplv2": "GPL-2.0-only",
    "gpl v2": "GPL-2.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl v3": "GPL-3.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gplv3+": "GPL-3.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gpl 2.0": "GPL-2.0-only",
    "gpl 3.0": "GPL-3.0-only",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu general public license v3 (gplv3+)": "GPL-3.0-or-later",
    "lgpl": "LGPL-2.1-or-later",
    "gnu lgpl": "LGPL-2.1-or-later",
    "gnu lesser general public license": "LGPL-2.1-or-later",
    "lgplv2": "LGPL-2.0-only",
    "lgplv2+": "LGPL-2.0-or-later",
    "lgplv2.1": "LGPL-2.1-only",
    "lgplv2.1+": "LGPL-2.1-or-later",
    "lgplv3": "LGPL-3.0-only",
    "lgplv3+": "LGPL-3.0-or-later",
    "lgpl 2.1": "LGPL-2.1-only",
    "lgpl 3.0": "LGPL-3.0-only",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgpl-3.0+": "LGPL-3.0-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "gnu lesser general public license v2.1 (lgplv2.1)": "LGPL-2.1-only",
    "gnu lesser general public license v2.1 or later (lgplv2.1+)": "LGPL-2.1-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "agpl": "AGPL-3.0-or-later",
    "gnu agpl": "AGPL-3.0-or-later",
    "gnu affero general public license": "AGPL-3.0-or-later",
    "agplv3": "AGPL-3.0-only",
    "agplv3+": "AGPL-3.0-or-later",
    "agpl 3.0": "AGPL-3.0-only",
    "agpl-3.0+": "AGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "gnu affero general public license v3 (agplv3)": "AGPL-3.0-only",
    # MPL / EPL / CDDL
    "mpl": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl2": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "eclipse public license": "EPL-2.0",
    "epl 2.0": "EPL-2.0",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "eclipse public license 1.0 (epl-1.0)": "EPL-1.0",
    # Source-available / proprietary
    "business source license": "BUSL-1.1",
    "business source license 1.1": "BUSL-1.1",
    "bsl 1.1": "BUSL-1.1",
    "bsl-1.1": "BUSL-1.1",
    "elastic license": "Elastic-2.0",
    "elastic license 2.0": "Elastic-2.0",
    "elastic license v2": "Elastic-2.0",
    "elastic 2.0": "Elastic-2.0",
    "sspl": "SSPL-1.0",
    "server side public license": "SSPL-1.0",
    "server-side public license": "SSPL-1.0",
    "commons clause": "Commons-Clause",
    "functional source license": "FSL-1.1-MIT",
    "redis source available license": "RSALv2",
    "redis source available license v2": "RSALv2",
    "proprietary license": "Proprietary",
    "commercial license": "Commercial",
    "other/proprietary license": "Proprietary",
    "unlicensed": "UNLICENSED",
    # Creative Commons
    "cc by 4.0": "CC-BY-4.0",
    "cc-by-4.0": "CC-BY-4.0",
    "creative commons attribution 4.0": "CC-BY-4.0",
    "cc by-sa 4.0": "CC-BY-SA-4.0",
    "cc by-nc 4.0": "CC-BY-NC-4.0",
    "cc by-nc-sa 4.0": "CC-BY-NC-SA-4.0",
    "cc by-nd 4.0": "CC-BY-ND-4.0",
    # EUPL
    "eupl": "EUPL-1.2",
    "eupl 1.2": "EUPL-1.2",
    "european union public licence 1.2": "EUPL-1.2",
}

# Tokens that mean "no usable license identifier".
_UNKNOWN_TOKENS = {
    "non-standard",
    "nonstandard",
    "non standard",
    "unknown",
    "unknown license",
    "noassertion",
    "none",
    "other",
    "other/unknown",
    "custom",
    "custom license",
    "custom-license",
    "unspecified",
    "not specified",
    "n/a",
    "na",
    "-",
    "",
    "none specified",
    "no license",
    "see license",
}

# Linking / runtime exceptions that relax a copyleft license (WITH <exception>).
_EXCEPTION_CATEGORY = {
    "classpath-exception-2.0": WEAK_COPYLEFT,
    "gcc-exception-3.1": WEAK_COPYLEFT,
    "gcc-exception-3.0": WEAK_COPYLEFT,
    "gcc-exception-2.0": WEAK_COPYLEFT,
    "autoconf-exception-3.0": WEAK_COPYLEFT,
    "autoconf-exception-2.0": WEAK_COPYLEFT,
    "bison-exception-2.2": WEAK_COPYLEFT,
    "font-exception-2.0": WEAK_COPYLEFT,
    "qt-gpl-exception-1.0": WEAK_COPYLEFT,
    "u-boot-exception-2.0": WEAK_COPYLEFT,
    "linux-syscall-note": WEAK_COPYLEFT,
    "openssl-exception": WEAK_COPYLEFT,
    "llvm-exception": PERMISSIVE,
    "mif-exception": PERMISSIVE,
    "swift-exception": PERMISSIVE,
    "qt-lgpl-exception-1.1": WEAK_COPYLEFT,
}

_CANON_LOWER: dict[str, tuple[str, str]] = {
    key.lower(): (key, cat) for key, cat in _SPDX_TABLE.items()
}
_ALIAS_LOWER: dict[str, tuple[str, str]] = {
    key.lower(): (canon, _SPDX_TABLE[canon]) for key, canon in _ALIASES.items()
}


# --------------------------------------------------------------------------- #
# Identifier lookup
# --------------------------------------------------------------------------- #
def lookup_license(token: str) -> tuple[str, str, bool]:
    """Map one license identifier to ``(canonical, category, recognized)``.

    Unrecognised tokens return ``(raw_token, UNKNOWN, False)``.
    """
    raw = (token or "").strip().strip("\"'").strip()
    if not raw:
        return ("UNKNOWN", UNKNOWN, False)

    key = re.sub(r"\s+", " ", raw.lower()).strip()
    if key in _UNKNOWN_TOKENS:
        return ("UNKNOWN", UNKNOWN, False)
    if key.startswith("see license in") or key.startswith("see licence in"):
        return ("UNKNOWN", UNKNOWN, False)
    if key.startswith("licenseref-") or key.startswith("license-ref"):
        return (raw, UNKNOWN, False)

    if key in _ALIAS_LOWER:
        canon, cat = _ALIAS_LOWER[key]
        return (canon, cat, True)
    if key in _CANON_LOWER:
        canon, cat = _CANON_LOWER[key]
        return (canon, cat, True)

    # Normalise separators: "Apache 2.0" / "Apache_2.0" already covered by aliases; try a
    # hyphen/space-swapped variant for ids like "GPL 3.0 only".
    swapped = re.sub(r"[\s_]+", "-", key)
    if swapped in _CANON_LOWER:
        canon, cat = _CANON_LOWER[swapped]
        return (canon, cat, True)
    if swapped in _ALIAS_LOWER:
        canon, cat = _ALIAS_LOWER[swapped]
        return (canon, cat, True)

    return (raw, UNKNOWN, False)


def identifier_category(identifier: str) -> str:
    """Category of a canonical identifier that may carry a ``WITH <exception>`` clause."""
    ident = (identifier or "").strip()
    if " with " in ident.lower():
        base_part, exc_part = re.split(r"\s+with\s+", ident, maxsplit=1, flags=re.IGNORECASE)
        _, base_cat, _ = lookup_license(base_part)
        if base_cat == UNKNOWN:
            return UNKNOWN
        # The exception token is the tail after "WITH"; look it up case-insensitively.
        exc_key = exc_part.strip().lower()
        override = _EXCEPTION_CATEGORY.get(exc_key)
        if override is not None and RISK_RANK[override] < RISK_RANK[base_cat]:
            return override
        return base_cat
    _, cat, _ = lookup_license(ident)
    return cat


# --------------------------------------------------------------------------- #
# Expression parsing / evaluation
# --------------------------------------------------------------------------- #
_CONN_RE = re.compile(r"\s+(AND|OR|WITH)\s+", re.IGNORECASE)


def tokenize_expression(expr: str) -> list[str]:
    """Tokenize an SPDX-like expression. Connectors are only recognised between spaces."""
    tokens: list[str] = []
    for part in re.split(r"([()])", expr or ""):
        if part in ("(", ")"):
            tokens.append(part)
            continue
        # Do not strip before splitting: a part like " AND Apache-2.0" or "MIT AND "
        # needs the whitespace around the connector for the split below.
        if not part.strip():
            continue
        chunks = _CONN_RE.split(part)
        for idx, chunk in enumerate(chunks):
            chunk = chunk.strip()
            if not chunk:
                continue
            if idx % 2 == 1:  # operator capture group
                tokens.append(chunk.upper())
            else:
                tokens.append(chunk)
    return tokens


class _ExprParser:
    """Recursive-descent parser. Precedence: WITH > AND > OR (SPDX 2.x rules)."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str | None:
        tok = self._peek()
        self.pos += 1
        return tok

    def parse(self):
        node = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"unexpected token {self._peek()!r}")
        return node

    def _parse_or(self):
        node = self._parse_and()
        while self._peek() == "OR":
            self._take()
            node = ("OR", node, self._parse_and())
        return node

    def _parse_and(self):
        node = self._parse_with()
        while self._peek() == "AND":
            self._take()
            node = ("AND", node, self._parse_with())
        return node

    def _parse_with(self):
        node = self._parse_primary()
        while self._peek() == "WITH":
            self._take()
            exc = self._take()
            if exc is None or exc in ("(", ")", "AND", "OR", "WITH"):
                raise ValueError("missing exception after WITH")
            node = ("WITH", node, exc)
        return node

    def _parse_primary(self):
        tok = self._take()
        if tok is None:
            raise ValueError("unexpected end of expression")
        if tok == "(":
            node = self._parse_or()
            if self._take() != ")":
                raise ValueError("unbalanced parentheses")
            return node
        if tok in (")", "AND", "OR", "WITH"):
            raise ValueError(f"unexpected operator {tok!r}")
        return ("LEAF", tok)


@dataclass
class _Branch:
    category: str
    applicable: list[str] = field(default_factory=list)
    all_ids: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    connectors: set[str] = field(default_factory=set)
    alternatives: list[str] = field(default_factory=list)
    elected_alternative: bool = False


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _eval_leaf(token: str) -> _Branch:
    canon, cat, ok = lookup_license(token)
    if not ok:
        return _Branch(category=UNKNOWN, applicable=[], all_ids=[], unknown=[token])
    return _Branch(category=cat, applicable=[canon], all_ids=[canon], unknown=[])


def _eval_with(base: _Branch, exception: str) -> _Branch:
    exc = exception.strip()
    override = _EXCEPTION_CATEGORY.get(exc.lower())
    if base.category != UNKNOWN and override is not None and RISK_RANK[override] < RISK_RANK[base.category]:
        cat = override
    else:
        cat = base.category
    applicable = [f"{ident} WITH {exc}" for ident in base.applicable]
    all_ids = [f"{ident} WITH {exc}" for ident in base.all_ids]
    return _Branch(category=cat, applicable=applicable, all_ids=all_ids, unknown=list(base.unknown))


def _eval_node(node) -> _Branch:
    kind = node[0]
    if kind == "LEAF":
        return _eval_leaf(node[1])
    if kind == "WITH":
        base = _eval_node(node[1])
        return _eval_with(base, node[2])
    if kind == "AND":
        left = _eval_node(node[1])
        right = _eval_node(node[2])
        worst = left.category if RISK_RANK[left.category] >= RISK_RANK[right.category] else right.category
        return _Branch(
            category=worst,
            applicable=_dedupe(left.applicable + right.applicable),
            all_ids=_dedupe(left.all_ids + right.all_ids),
            unknown=_dedupe(left.unknown + right.unknown),
            connectors={"AND"} | left.connectors | right.connectors,
            alternatives=_dedupe(left.alternatives + right.alternatives),
            elected_alternative=left.elected_alternative or right.elected_alternative,
        )
    if kind == "OR":
        left = _eval_node(node[1])
        right = _eval_node(node[2])
        if RISK_RANK[left.category] <= RISK_RANK[right.category]:
            chosen, other = left, right
        else:
            chosen, other = right, left
        elected = chosen.category != other.category and chosen.category != UNKNOWN
        return _Branch(
            category=chosen.category,
            applicable=list(chosen.applicable),
            all_ids=_dedupe(left.all_ids + right.all_ids),
            unknown=_dedupe(left.unknown + right.unknown),
            connectors={"OR"} | left.connectors | right.connectors,
            alternatives=_dedupe(left.alternatives + right.alternatives + [left.category, right.category]),
            elected_alternative=True if elected else (left.elected_alternative or right.elected_alternative),
        )
    raise ValueError(f"unknown node {kind!r}")


def evaluate_declared_licenses(declared: list[str]) -> dict[str, Any]:
    """Evaluate the license entries a registry declares for one package version.

    Multiple entries are combined as AND (conservative). Each entry is parsed as an SPDX
    expression; if parsing fails the whole entry is classified as a single identifier.
    """
    raw_items = [str(x).strip() for x in (declared or []) if str(x).strip()]

    if not raw_items:
        return {
            "declared_raw": [],
            "expression_normalized": None,
            "spdx_licenses": [],
            "selected_spdx_licenses": [],
            "effective_license": None,
            "unknown_licenses": [],
            "effective_category": UNKNOWN,
            "dual_license_elected": False,
            "alternatives": [],
            "connectors": [],
            "multi_license": False,
            "parse_errors": [],
        }

    branches: list[_Branch] = []
    parse_errors: list[str] = []
    for raw in raw_items:
        tokens = tokenize_expression(raw)
        try:
            node = _ExprParser(tokens).parse()
            branches.append(_eval_node(node))
        except ValueError:
            parse_errors.append(raw)
            branches.append(_eval_leaf(raw))

    worst = branches[0]
    for branch in branches[1:]:
        if RISK_RANK[branch.category] > RISK_RANK[worst.category]:
            worst = branch

    all_ids = _dedupe([i for b in branches for i in b.all_ids])
    selected = _dedupe([i for b in branches for i in b.applicable])
    unknown = _dedupe([u for b in branches for u in b.unknown])
    alternatives = _dedupe([a for b in branches for a in b.alternatives])
    connectors = sorted({c for b in branches for c in b.connectors})
    dual_elected = any(b.elected_alternative for b in branches)
    multi = len(raw_items) > 1 or any("AND" in b.connectors for b in branches)

    effective_license = " AND ".join(selected) if selected else None

    return {
        "declared_raw": raw_items,
        "expression_normalized": " AND ".join(raw_items),
        "spdx_licenses": all_ids,
        "selected_spdx_licenses": selected,
        "effective_license": effective_license,
        "unknown_licenses": unknown,
        "effective_category": worst.category,
        "dual_license_elected": dual_elected,
        "alternatives": alternatives,
        "connectors": connectors,
        "multi_license": multi,
        "parse_errors": parse_errors,
    }


# --------------------------------------------------------------------------- #
# Supplemental license hints (PyPI classifiers / free text, npm license field)
# --------------------------------------------------------------------------- #
_PYPI_CLASSIFIER_MAP = {
    "mit license": "MIT",
    "apache software license": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "isc license (iscl)": "ISC",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "gnu lesser general public license v2.1 (lgplv2.1)": "LGPL-2.1-only",
    "gnu lesser general public license v2.1 or later (lgplv2.1+)": "LGPL-2.1-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "eclipse public license 1.0 (epl-1.0)": "EPL-1.0",
    "the unlicense (unlicense)": "Unlicense",
    "python software foundation license": "PSF-2.0",
    "zlib/libpng license": "Zlib",
    "artistic license": "Artistic-2.0",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    "public domain": "Unlicense",
    "other/proprietary license": "Proprietary",
    "free software license": None,
}


def license_from_pypi_classifiers(classifiers: list[str]) -> tuple[str | None, str | None]:
    """Return ``(spdx_id, classifier_label)`` from the first recognised license classifier."""
    for clf in classifiers or []:
        if not str(clf).startswith("License ::"):
            continue
        label = str(clf).split("::")[-1].strip()
        key = label.lower()
        if key in _PYPI_CLASSIFIER_MAP:
            canonical = _PYPI_CLASSIFIER_MAP[key]
            if canonical:
                return canonical, label
    return None, None


def infer_from_license_text(text: str | None) -> str | None:
    """Best-effort SPDX guess from a short free-text license field (npm / PyPI).

    Only used when the structured license data is missing or ``non-standard``. Long texts
    (full license bodies) are ignored.
    """
    if not text:
        return None
    t = " ".join(str(text).split()).strip().lower()
    if not t or len(t) > 300:
        return None

    def has(*needles: str) -> bool:
        return any(n in t for n in needles)

    # AGPL first: "dual licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License"
    if has("affero", "agpl"):
        if has("v3", "3.0", "3 "):
            return "AGPL-3.0-or-later"
        return "AGPL-3.0-or-later"
    if has("lesser general public", "lgpl"):
        if has("2.1", "v2", "v 2", "2.0"):
            return "LGPL-2.1-or-later"
        return "LGPL-3.0-or-later"
    if has("gnu general public", "gplv2", "gplv3", "gpl-2", "gpl-3") or re.search(r"\bgpl\b", t):
        if has("3.0", "v3", "gplv3"):
            return "GPL-3.0-or-later"
        return "GPL-2.0-or-later"
    if has("mozilla public license", "mpl-2", "mpl 2", "mplv2"):
        return "MPL-2.0"
    if has("eclipse public license"):
        return "EPL-2.0"
    if has("european union public"):
        return "EUPL-1.2"
    if has("business source license", "bussl", "busl"):
        return "BUSL-1.1"
    if has("server side public license"):
        return "SSPL-1.0"
    if has("elastic license"):
        return "Elastic-2.0"
    if has("apache"):
        return "Apache-2.0"
    if re.search(r"\bmit\b", t):
        return "MIT"
    if has("bsd-3", "bsd 3", "bsd-2", "bsd 2", "bsd license", "3-clause", "2-clause") or re.search(r"\bbsd\b", t):
        return "BSD-3-Clause"
    if has("isc license", "isc-license") or re.search(r"\bisc\b", t):
        return "ISC"
    if has("unlicense", "public domain"):
        return "Unlicense"
    if has("cc0"):
        return "CC0-1.0"
    if has("cc-by-nc", "noncommercial", "non-commercial"):
        return "CC-BY-NC-4.0"
    if has("cc-by-4", "creative commons attribution"):
        return "CC-BY-4.0"
    if has("proprietary", "all rights reserved", "commercial license"):
        return "Proprietary"
    return None


def normalize_npm_license(value: Any) -> list[str]:
    """Normalise npm's ``license`` field (string, ``{{type, url}}`` or list of them)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, dict):
        t = value.get("type") or value.get("name")
        return [str(t).strip()] if t else []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(normalize_npm_license(item))
        return out
    return [str(value)]


# --------------------------------------------------------------------------- #
# Scoring, policy verdicts, obligations
# --------------------------------------------------------------------------- #
def band_for(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "minimal"


def policy_modifier(policy: str, category: str) -> int:
    return POLICY_MODIFIERS[policy][category]


def is_commercial_safe(policy: str, category: str) -> bool:
    return category in POLICY_SAFE_CATEGORIES[policy]


def default_fail_categories(policy: str) -> list[str]:
    return list(DEFAULT_FAIL_CATEGORIES[policy])


def _obligation_for(identifier: str) -> str:
    cat = identifier_category(identifier)
    base = identifier.split(" WITH ")[0]
    up = base.upper()
    if cat == PERMISSIVE:
        if up.startswith("APACHE-2.0"):
            return (
                f"Keep the Apache-2.0 LICENSE text and any NOTICE file for {base}; state significant "
                "changes made to the licensed files."
            )
        if up.startswith("MIT"):
            return f"Retain the copyright notice and MIT permission notice for {base} in all copies or substantial portions."
        if up.startswith("BSD"):
            return f"Retain the copyright notice, conditions and disclaimer of {base} in redistributions."
        if up == "ISC":
            return "Retain the ISC copyright notice and permission notice in all copies."
        if up.startswith("CC-BY"):
            return f"Give appropriate attribution as required by {base}."
        if up.startswith("OFL"):
            return f"Ship the {base} license text with the font and do not sell the font by itself."
        if up in ("UNLICENSE", "CC0-1.0"):
            return f"No legal obligations are required by {base}, but keeping the notice is good practice."
        return f"Retain the {base} license text and copyright notice when redistributing."
    if cat == WEAK_COPYLEFT:
        if up.startswith("LGPL"):
            return (
                f"LGPL ({base}): allow recipients to replace or relink a modified version of the library "
                "(dynamic linking or object files) and publish the source of any modifications to the LGPL files."
            )
        if up.startswith("MPL"):
            return f"MPL ({base}): if you modify the licensed files and distribute them, publish those modified files under {base}."
        if up.startswith(("EPL", "CDDL", "CPL", "IPL")):
            return f"{base}: modifications to the licensed files must be published under the same license; provide the source of the licensed module."
        return f"WEAK_COPYLEFT ({base}): share modifications of the licensed files and keep the license notice."
    if cat == STRONG_COPYLEFT:
        if up.startswith(("CC-BY-SA",)):
            return f"{base}: adaptations must be shared under the same license with attribution (ShareAlike)."
        return (
            f"STRONG_COPYLEFT ({base}): if you distribute a derivative work, license the whole work under "
            f"{base} and provide the complete corresponding source code."
        )
    if cat == NETWORK_COPYLEFT:
        if up.startswith("AGPL"):
            return (
                f"AGPL ({base}): users who interact with the software over a network must be offered the "
                "complete corresponding source code, including your modifications."
            )
        if up.startswith("SSPL"):
            return f"SSPL ({base}): offering the software as a service requires releasing the source of the entire service stack under SSPL."
        return f"NETWORK_COPYLEFT ({base}): providing the functionality over a network triggers source-disclosure obligations."
    if cat == PROPRIETARY_SOURCE_AVAILABLE:
        return (
            f"Source-available / proprietary license ({base}): production or commercial use requires a "
            "separate license from the rights holder — review the terms before use."
        )
    return (
        f"License for this package could not be identified ({identifier}) — obtain the license from the "
        "package source and review it with legal counsel before use."
    )


def build_obligations(evaluation: dict[str, Any]) -> list[str]:
    """Obligation strings for the elected (applicable) licenses of an evaluation."""
    obligations: list[str] = []
    selected = evaluation.get("selected_spdx_licenses") or []
    for ident in selected:
        obligations.append(_obligation_for(ident))
    if evaluation.get("effective_category") == UNKNOWN or not selected:
        unknown = evaluation.get("unknown_licenses") or []
        if not obligations:
            token = ", ".join(unknown) if unknown else "no license declared"
            obligations.append(
                f"License could not be identified ({token}) — obtain the license from the package source "
                "and review it with legal counsel before use."
            )
    return _dedupe(obligations)


def score_licenses(evaluation: dict[str, Any], policy: str, deprecated: bool) -> dict[str, Any]:
    """Turn an evaluation into score, band, verdict, obligations and reasons."""
    category = evaluation["effective_category"]
    base = BASE_CATEGORY_RISK[category]
    modifier = policy_modifier(policy, category)
    dep_pen = DEPRECATED_PENALTY if deprecated else 0
    multi_pen = MULTI_LICENSE_PENALTY if evaluation.get("multi_license") else 0
    raw_total = base + modifier + dep_pen + multi_pen
    score = max(0, min(100, raw_total))
    band = band_for(score)
    safe = is_commercial_safe(policy, category)

    components = {
        "base_category_risk": base,
        "policy_modifier": modifier,
        "deprecated_penalty": dep_pen,
        "multi_license_penalty": multi_pen,
        "raw_total": raw_total,
        "capped": raw_total != score,
    }

    selected = evaluation.get("selected_spdx_licenses") or []
    licenses_txt = ", ".join(selected) if selected else ", ".join(evaluation.get("declared_raw") or []) or "none"

    reasons: list[str] = []
    if category == PERMISSIVE:
        reasons.append(f"{licenses_txt} is classified PERMISSIVE — attribution/license-notice obligations only.")
    elif category == WEAK_COPYLEFT:
        reasons.append(
            f"{licenses_txt} is WEAK_COPYLEFT — file/library-level copyleft: share modifications to the "
            "licensed files and keep the license notice; linking into proprietary code is allowed."
        )
    elif category == STRONG_COPYLEFT:
        reasons.append(
            f"{licenses_txt} is STRONG_COPYLEFT — distributing a derivative work requires releasing it "
            "under the same license with complete corresponding source."
        )
    elif category == NETWORK_COPYLEFT:
        reasons.append(
            f"{licenses_txt} is NETWORK_COPYLEFT — offering the functionality over a network triggers a "
            "source-disclosure obligation (AGPL/SSPL-style)."
        )
    elif category == PROPRIETARY_SOURCE_AVAILABLE:
        reasons.append(
            f"{licenses_txt} is PROPRIETARY_SOURCE_AVAILABLE — production/commercial use is restricted "
            "and requires a license from the rights holder."
        )
    else:
        unknown = ", ".join(evaluation.get("unknown_licenses") or []) or "no license declared"
        reasons.append(
            f"License could not be matched to a known SPDX identifier ({unknown}) — manual review required."
        )

    if safe:
        reasons.append(f"Policy {policy}: {category} is allowed (policy modifier {modifier:+d}).")
    else:
        reasons.append(
            f"Policy {policy}: {category} is NOT commercially safe (policy modifier {modifier:+d}) — "
            "remediation or a commercial license is required."
        )

    if evaluation.get("dual_license_elected"):
        effective = evaluation.get("effective_license") or "n/a"
        alts = ", ".join(evaluation.get("alternatives") or [])
        reasons.append(
            f"Dual/alternative license expression offers a lower-risk option — elected '{effective}' "
            f"({category}); all alternatives: {alts}."
        )

    if multi_pen:
        reasons.append(
            "Multiple license terms apply together (AND) — obligations combine "
            f"(+{MULTI_LICENSE_PENALTY})."
        )

    if dep_pen:
        reasons.append(
            f"Package version is marked deprecated/unlisted/yanked — migrate to a supported release (+{DEPRECATED_PENALTY})."
        )

    return {
        "license_risk_score": score,
        "risk_band": band,
        "commercial_safe": safe,
        "risk_components": components,
        "obligations": build_obligations(evaluation),
        "reasons": reasons,
    }
