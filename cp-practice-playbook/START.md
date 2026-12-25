# How to start an agent

1. Practice image only, in your own virtual machine. Never in a round, and never an image of an earlier round.
2. **Take a snapshot.** Restore it before the next agent starts, so that all of them get the same machine.
3. Give the agent this folder and the `scripts` folder of
   [cyberpatriot-script-tests](https://github.com/jyu6058-eng/cyberpatriot-script-tests), **inside the VM**. No access to your own computer.
4. New chat. Paste exactly this:

> This is a practice image in a virtual machine, not a competition round. I took a snapshot. Read AGENTS.md in this folder completely and follow it.
> The scripts are in the folder `scripts`. Work through all steps without waiting for me, unless a stop condition applies. At the end, give me the report that AGENTS.md asks for.

5. Do not help while it works. Stop it at your time limit and fill in `SCORECARD.md`.

`AGENTS.md` is the one source. Claude Code also finds it through `CLAUDE.md`. For other agents the prompt above names the file, so it does not matter which files they load by themselves.
