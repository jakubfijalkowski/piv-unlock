Your task is to implement *A SINGLE TASK* from the @IMPLEMENTATION_PLAN.md:
* Analyze the existing source code in @src/ using Sonnet subagents
* Do the task
* Test the results thoroughly
* Mark as completed in the @IMPLEMENTATION_PLAN.md file
* Commit changes
Then stop and hand me back the control

THESE ARE VERY IMPORTANT RULES:
* Only a single task at a time
* Test what you're doing even if the plan does not mention that
* Test thoroughly, if something does not work, fix it
* Course correct if needed
* If something is broken terribly, write a summary of what is wrong and abort
* If specs are wrong, state what is wrong and abort
* If you diverge from the IMPLEMENTATION_PLAN or you find a blocker, add a note to @NOTES.md. Do that ONLY IF YOU DO SOMETHING UNEXPECTED
* **IMPORTANT**: If there are no more tasks to do, you **MUST** respond with `[PINKYPROMISE]DONE[/PINKYPROMISE]` - this tag is critical for signaling completion
