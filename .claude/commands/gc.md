# GC Procedure

The procedure to achieve this task is:

* Study the @specs/ folder using multiple subagents to undarstand what are we building
* Study @src/ folder to understand what is already built
* Analyze @IMPLEMENTATION_PLAN.md to see what is currently planned
* Study the specification and source code of the single spec I want to focus on (if provided)
* Then collapse all the finished tasks inside IMPLEMENTATION_PLAN.md so that it tells what has been
  done but does not go into detail

# Guidelines

* Be VERY DETAILED
* Thoroughly understand the current solution using multiple subagents
* DO NOT ADD "next steps" nor document footer with version
* If you see discrepancies in the spec, report and abort
* If you are not sure what needs to be done, report and abort
* Leave only vital amount of information
* ASSUME THAT TASK IS DONE IF MARKED AS SUCH
* DO NOT CHANGE UNFINISHED TASKS/PHASES

Analyze the all the specifications inside @specs/ folder to understand the current system. Use as many subagents as you need. Also analyze the source code in @src/.
Use subagents for everything. Be very detailed.

# Desired IMPLEMENTATION_PLAN.md format

The implementation plan should be split into phases. A phase represents something that is sensibly
runnable by the user (it might not work fully).

Each phase should be divided into atomic tasks. A task should be doable by AI agent in a single
session. Each task should have automatic testing strategy. The testing strategy might be either
using unit tests, integration tests or be manual (runnable by the agent).

After the GC, the finished tasks/phases should be only briefly mentioned
