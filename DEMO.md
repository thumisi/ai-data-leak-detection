# Five-minute Phase I demonstration

Before presenting, use **Reset Demo Data** and enter Employee Demo. Start with four seeded scans. Keep the same browser and address for the entire demonstration.

1. **Entry and scope (30 seconds).** Say: “Demo entry is not authentication. This Phase I frontend demonstrates the workflow using fictional records. Our optional local backend account login is separate.”
2. **Scan (60 seconds).** Open File Scan, choose Confidential payroll, click Use Sample Metadata, then Run Demo Scan. Point to 74/100, High, and Block. Say: “The selected scenario supplies fixed findings. We do not inspect the file contents yet.”
3. **Explain risk (45 seconds).** Open View Risk Analysis. Show the same scan ID, 74/100, factors, weighted sum, and inclusive 61–80 High range. Say: “These are illustrative policy inputs, not measured AI predictions.”
4. **Transfer decision (60 seconds).** Open Simulate Transfer and choose a fictional destination. Show the Block result and its explanation. Then choose an internal-document record, show the warning, cancel once, then confirm. Say: “No file leaves the app. Block prevents only this simulated operation.”
5. **Administrator review (60 seconds).** Logout, enter Admin Demo, open Incidents, search payroll, and review the new scan. Select Genuine threat and Under Review; enter a fictional note. Save Feedback and refresh. The review stays saved and the original Block decision remains unchanged.
6. **Summarize current work (25 seconds).** Show dashboard totals and explain that all pages use the same records. Show CSV export only after manually checking downloads in the presentation browser. Say: “Real Regex/NLP detection, ML behaviour analysis, and transfer integrations are future work.”

Optional account demo: start the backend, expand Backend sign-in / registration, register a fictional employee, then sign in. Explain that this authenticates against SQLite but scans/reviews remain local browser demonstrations. New accounts cannot self-select an admin role.

Do not claim device/USB/network monitoring, a working AI engine, accuracy figures, real transfer blocking, or automatic model retraining. If a browser storage warning appears, explain that persistence is unavailable and continue without refreshing.
