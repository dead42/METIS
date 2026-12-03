"""Application version and release history.

One place for the version shown in the API description and in Admin Settings →
System, and for the release notes shown there. When releasing, add the new
entry at the top of ``RELEASE_NOTES``, set ``APP_VERSION`` to match, and add
the same entry to the Version History section of README.md.
"""

APP_VERSION = "2.8.0"

RELEASE_NOTES = [
    {
        "version": "2.8.0",
        "date": "December 2026",
        "highlights": [
            "Missions: shared or restricted workspaces that link existing investigations, hunts, and IPAM assets without copying them.",
            "Evidence-grounded reports: selection-scoped evidence with provenance, an optional analyst-reviewed AI brief, and Markdown rendered properly in exported comments.",
            "Dashboard rebuilt around what is happening, what needs focus, and who needs support: status strip, stale investigations, intel request tracking, workload by analyst, and work without an owner.",
            "Campaign clusters and C2 beaconing candidates moved to Correlation Hub.",
            "AI reliability: the enable setting fails closed, a readiness status is reported, clear error messages reach the user, chat streams always end cleanly, and a provider that is down at startup is kept and retried.",
            "AI follow-ups on a case: refresh the briefing after new evidence, extract IOCs after text edits, and draft a closing summary for review.",
            "Editable AI prompts in Admin Settings, with test, compare, history, and reset to the original.",
            "AI job log, rule tuning candidates from analyst feedback, and a trusted-target check for internal AI provider addresses.",
            "Numbered database migrations, a fix for IPAM statistics on populated inventories, and a complete import table configuration.",
            "Illustrated user guide published as the project Wiki.",
        ],
    },
    {
        "version": "2.7.0",
        "date": "February 2026",
        "highlights": [
            "Contextual suggestions redesigned around extracted indicators, searching seven data sources at once.",
        ],
    },
    {
        "version": "2.6.0",
        "date": "February 2026",
        "highlights": [
            "Project restructured into a feature-based layout; configurable session timeout for administrators.",
        ],
    },
    {
        "version": "2.5.0",
        "date": "February 2026",
        "highlights": [
            "HTTPS with auto-generated certificates and the Rule Repository distribution server.",
        ],
    },
]
