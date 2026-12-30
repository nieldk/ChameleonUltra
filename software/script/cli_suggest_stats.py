#!/usr/bin/env python3
"""Print next-command prediction accuracy from the local suggest db.
Developer tool to decide whether the frequency model earns its place.
hit_rate covers the empty-line next-command prediction only, not prefix
completion."""

import cli_suggest

d = cli_suggest.CommandSuggester().stats()
print(f"commands recorded : {d['total']}")
print(f"had a prediction  : {d['predicted']} ( {d['coverage']:.0%} coverage )")
print(f"prediction correct: {d['hit']} ( {d['hit_rate']:.0%} hit-rate )")
