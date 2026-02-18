# Do a full review of the project

Your task is to do a thorough review of the code that is inside this PR (if there is no PR, then
full repository).

* Spawn all 11 review subagents in parallel using the Task tool with the following agent types:
    - review-code-quality
    - review-security
    - review-architecture
    - review-error-handling
    - review-cli-ux
    - review-test-quality
    - review-dependencies
    - review-concurrency
    - review-data-integrity
    - review-compliance
    - review-soundness
* Get the report back from each agent
* Select first not-answered review finding
* Critically asses if it makes sense and should be fixed
* If it should be, fix it
* If not, write it down to pr_report.md with your explanation
* Commit changes
* Go to next

# Guidelines

THESE ARE VERY IMPORTANT RULES:

* Make sure the subagents do a very detailed review
* Do not analyze source code at the beginning, each subagent should analyze the code themselves
* Each subagent focuses on a specific angle as defined by its agent prompt
* Don't assume a finding is always right, always check
* DO NOT CHANGE THE FUNCTIONALITIES OF THE APP, they are good
* Security problems should be reported in pr_report.md even if you fix them
