import sys

import cu

message = ' '.join(sys.argv[1:]) or 'Hello from Python'
print(cu.console('rem ' + message), end='')