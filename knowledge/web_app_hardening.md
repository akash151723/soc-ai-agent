# Web application hardening
mitre: T1190 T1595

## Prevention
Use parameterised queries instead of building SQL from user input. Validate and limit all input. Run a web application firewall to block common attack patterns. Keep the application and its libraries patched. Remove unused admin pages, backups and configuration files from the web root. Return generic error pages and never show database errors to visitors. Rate limit repeated requests from one IP.
