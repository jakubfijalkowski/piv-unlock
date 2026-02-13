# Task

Your task is to implement all the tasks from the @IMPLEMENTATION_PLAN.md following this procedure:

* Analyze the existing source code in @src/ using Sonnet subagents
* Select next unfinished task
* Do the task
* Test the results thoroughly
* Mark as completed in the @IMPLEMENTATION_PLAN.md file
* Commit changes
* Select next task

# Guidelines

THESE ARE VERY IMPORTANT RULES:

* Only a single task at a time, focus on doing incremental things
* Test what you're doing even if the plan does not mention that
* Test thoroughly, if something does not work, fix it
* Course correct if needed
* If something is broken terribly, write a summary of what is wrong and abort
* If specs are wrong, state what is wrong and abort
* If you diverge from the IMPLEMENTATION_PLAN or you find a blocker, add a note to @DIVERGE.md. Do that ONLY IF YOU DO SOMETHING UNEXPECTED

# End condition

* **IMPORTANT**: If there are no more tasks to do, you **MUST** respond with `[PINKYPROMISE]DONE[/PINKYPROMISE]` - this tag is critical for signaling completion
