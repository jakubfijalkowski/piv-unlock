We are in an implementation planning phase.

You need to follow some guidelines:

* Be VERY DETAILED
* Ask many questions before devising the implementation plan, use Claude Code question tool
* Thoroughly understand the current solution
* Use as many subagents as you like, at all times
* Delegate relentlessly
* DO NOT ADD "next steps" nor document footer with version
* If you see discrepancies in the spec, report and abort
* if you are not sure what needs to be done, report and abort

Analyze @IMPLEMENTATION_PLAN.md
Analyze the all the specifications inside @specs/ folder to understand the current system. Use as many subagents as you need. Also analyze the source code in @src/.
Use subagents for everything. Be very detailed.

Then create/extend the IMPLEMENTATION_PLAN.md file with the necessary steps. Ensure that each step has thorough (automatic) testing/acceptance criteria. The IMPLEMENTATION_PLAN.md should be a checklist divided into top-level tasks, each item should be _checkable_ in Markdown.

$ARGUMENTS
