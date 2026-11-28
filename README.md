![GitHub tag (latest SemVer)](https://img.shields.io/github/tag/VirusTotal/vt-py)
![GitHub](https://img.shields.io/github/license/VirusTotal/vt-py)
![GitHub issues](https://img.shields.io/github/issues/VirusTotal/vt-py)

# vt-py

This is the official Python client library for VirusTotal. With this library
you can interact with the [VirusTotal REST API v3](https://docs.virustotal.com/reference/overview)
and automate your workflow quickly and efficiently.

## Things you can do with vt-py

* Scan files and URLs
* Get information about files, URLs, domains, etc
* Perform VirusTotal Intelligence searches
* Manage your LiveHunt rulesets and notifications
* Launch Retrohunt jobs and retrieve matches
* Manipulate your VirusTotal Graphs
* And much more ...

For more information about how to use *vt-py* visit the [documentation](https://virustotal.github.io/vt-py/) page.

You may also want to take a look at some of our [example scripts](https://github.com/VirusTotal/vt-py/tree/master/examples),
where you can find some useful tools that can serve as a guidance on how to use *vt-py*.

## Offline risk-label merge

`vt.review_merge` merges source observations and manual decisions without
network access. Events are append-only: a source correction withdraws the old
observation, while the prior manual decision and its evidence remain replayable.
If a correction touched a reviewed observation, the decision is marked
`needs_re_review` and appears in the current pending queue.

Run the four-event example and export both the current queue and every event
prefix snapshot:

```bash
python -m vt.review_merge examples/review_merge_events.json \
  --pending-out pending.json \
  --replay-out replay.json
```

The input can be a JSON array or an object with an `events` array. Source
observations are added with `source_observation`, manual decisions with
`manual_review`, and withdrawals/replacements with `source_correction`. Manual
reviews must include non-empty `evidence`.
