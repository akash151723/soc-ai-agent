# Architecture

Logs -> [Parser] -> common events -> [SQLite]
     -> [Detection rules] -> [Correlation] -> [Severity score]
     -> [AI Agent: investigate -> analyse (LLM) -> choose actions]
     -> [Human approval] -> [Tools: block IP, disable user, ticket]

Safety design: the AI chooses WHICH tool; the code fills in the arguments;
dangerous tools need a human "y". All actions are logged in data/actions.log.
