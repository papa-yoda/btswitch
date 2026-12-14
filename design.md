BTSwitch — Product Design Overview BTSwitch is a lightweight, cross-platform utility 
for seamlessly switching Bluetooth peripherals between macOS and Linux computers. The 
primary use case is switching an Apple Magic Trackpad between multiple MacBooks and an 
Omarchy desktop without manually disconnecting, unpairing, re-pairing or plugging in a 
USB cable. The experience should resemble switching AirPods between devices while 
preserving native peripheral functionality. Installation & Setup The project should be 
maintained in a Git repository that can be cloned onto any participating computer. 
Provide a simple, guided setup experience that handles dependencies, configuration, 
permissions and system readiness. Users should be able to pull updates and upgrade 
their installation without losing their configuration. Terminal User Interface Provide 
a clean, responsive, keyboard-navigable TUI for managing computers, peripherals and 
connections. The TUI should allow users to: * Register, configure and remove computers. 
* Discover Bluetooth peripherals across registered computers. * Select and manage 
peripherals. * View computer availability and peripheral connection status. * Transfer 
peripherals between computers. * Diagnose and resolve configuration or connection 
issues. Users should be able to manage configuration through both the TUI and a 
configuration file. Only explicitly registered computers should be queried. Core 
Experience Take Request a peripheral from the current computer. BTSwitch automatically 
identifies where the peripheral is connected, releases it and establishes a local 
connection. Send Transfer a peripheral to a selected computer. Group Switching Transfer 
multiple peripherals, such as a keyboard and trackpad, together. Quick Switching 
Perform routine switching through a single keyboard shortcut or CLI command without 
opening the TUI. Reliability * Handle offline and sleeping computers gracefully. * 
Distinguish active connections from stale pairings. * Avoid unnecessary pairing 
operations. * Provide clear progress, error messages and recovery options. * Verify 
successful connections before reporting completion. * Minimize physical intervention 
and preserve native peripheral functionality. Product Principles * Simple: Minimal 
setup and a single-action switching experience. * Lightweight: Minimal dependencies and 
resource consumption. * Cross-platform: Consistent experience across macOS and Linux. * 
Secure: Only interact with authorized computers and peripherals. * Self-contained: No 
cloud services or dedicated server infrastructure. * Extensible: Support multiple 
computers and Bluetooth peripheral types. Desired Outcome I should be able to clone the 
repository onto any MacBook or Linux computer, complete guided setup, register my 
computers and discover my peripherals. Once configured, I should be able to sit down at 
any participating computer, press a keyboard shortcut and have my Magic Trackpad and 
other selected peripherals automatically connect to that computer.
Validate the feasibility and reliability of automated Bluetooth handoffs before investing heavily in the interface. The technical architecture and implementation approach are intentionally left open.
