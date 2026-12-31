---
layout: default
title: Configuration
nav_order: 3
permalink: /configuration/
---

# Configuration

owLSM has a single config file which controls every aspect of its behavior.  
See [How to generate a config](https://github.com/cybereason-labs/owLSM/blob/main/Rules/README.md) in the repo.

## Full Configuration Structure

<div class="interactive-code">
<pre><code>{
    "<a href="#features" class="code-link">features</a>": {
        "<a href="#features-file_monitoring" class="code-link">file_monitoring</a>": {
            "<a href="#features-file_monitoring-enabled" class="code-link">enabled</a>": true,
            "<a class="code-link">events</a>": {
                "<a href="#features-file_monitoring-events-chmod" class="code-link">chmod</a>": true,
                "<a href="#features-file_monitoring-events-chown" class="code-link">chown</a>": true,
                "<a href="#features-file_monitoring-events-file_create" class="code-link">file_create</a>": true,
                "<a href="#features-file_monitoring-events-unlink" class="code-link">unlink</a>": true,
                "<a href="#features-file_monitoring-events-rename" class="code-link">rename</a>": true,
                "<a href="#features-file_monitoring-events-write" class="code-link">write</a>": true,
                "<a href="#features-file_monitoring-events-read" class="code-link">read</a>": false,  # Due to high volume of read syscalls, we advise to disable.
                "<a href="#features-file_monitoring-events-mkdir" class="code-link">mkdir</a>": true,
                "<a href="#features-file_monitoring-events-rmdir" class="code-link">rmdir</a>": true
            }
        },
        "<a href="#features-shell_commands_monitoring" class="code-link">shell_commands_monitoring</a>": {
            "<a href="#features-shell_commands_monitoring-enabled" class="code-link">enabled</a>": true
        },
        "<a href="#features-network_monitoring" class="code-link">network_monitoring</a>": {
            "<a href="#features-network_monitoring-enabled" class="code-link">enabled</a>": true
        },
        "<a href="#features-anti_tampering" class="code-link">anti_tampering</a>": {
            "<a href="#features-anti_tampering-enabled" class="code-link">enabled</a>": false,
            "<a class="code-link">events</a>": {
                "<a href="#features-anti_tampering-events-signals" class="code-link">signals</a>": "EXCLUDE_EVENT",
                "<a href="#features-anti_tampering-events-ptrace" class="code-link">ptrace</a>": "EXCLUDE_EVENT"
            }
        },
        "<a href="#features-kernel_bugs_detection" class="code-link">kernel_bugs_detection</a>": {
            "<a href="#features-kernel_bugs_detection-enabled" class="code-link">enabled</a>": true
        },
        "<a href="#features-legacy_exec" class="code-link">legacy_exec</a>": false
    },
    "<a href="#userspace" class="code-link">userspace</a>": {
        "<a href="#userspace-max_events_queue_size" class="code-link">max_events_queue_size</a>": 10000,
        "<a href="#userspace-output_type" class="code-link">output_type</a>": "JSON",
        "<a href="#userspace-log_level" class="code-link">log_level</a>": "LOG_LEVEL_INFO",
        "<a href="#userspace-set_limits" class="code-link">set_limits</a>": true,
        "<a href="#userspace-log_location" class="code-link">log_location</a>": "/path/to/file.log" 
    },
    "<a href="#kernel" class="code-link">kernel</a>": {
        "<a href="#kernel-log_level" class="code-link">log_level</a>": "LOG_LEVEL_WARNING"
    },
    "<a href="{{ '/rules/' | relative_url }}" class="code-link">rules</a>": [ ... ]
}</code></pre>
</div>

---

## Configuration Reference

<h3 id="features" class="section-anchor">
  <span class="section-path">features</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> All monitoring features are enabled by default</p>
</div>
Control what security features are enabled.<br><br>
<strong>Features that are always enabled:</strong> exec monitoring, fork monitoring, and process exit monitoring.
</div>

<h3 id="features-file_monitoring" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> All filesystem monitoring features are enabled by default</p>
</div>

Controls file system monitoring. When enabled, owLSM hooks into file operations and can detect/prevent malicious file access.
</div>

<h3 id="features-file_monitoring-enabled" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>enabled</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Master switch for file system monitoring.
</div>

<h3 id="features-file_monitoring-events-chmod" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>chmod</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor chmod syscall
</div>

<h3 id="features-file_monitoring-events-chown" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>chown</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor chown syscall.<br>
<strong>Note:</strong> Not available on all kernels; owLSM disables it automatically when <code>lsm/path_chown</code> cannot load (<a href="https://github.com/iovisor/bcc/issues/3657">kernel limitation</a>).
</div>

<h3 id="features-file_monitoring-events-file_create" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>file_create</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor regular file creation
</div>

<h3 id="features-file_monitoring-events-unlink" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>unlink</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor unlink syscall (file deletion)
</div>

<h3 id="features-file_monitoring-events-mkdir" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>mkdir</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor mkdir syscall (directory creation)
</div>

<h3 id="features-file_monitoring-events-rmdir" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>rmdir</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor rmdir syscall (directory deletion)
</div>

<h3 id="features-file_monitoring-events-rename" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>rename</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor rename syscall
</div>

<h3 id="features-file_monitoring-events-write" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>write</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor write syscall. Only for regular files and symlinks.
</div>

<h3 id="features-file_monitoring-events-read" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>file_monitoring<span class="dot">.</span>events<span class="dot">.</span>read</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Monitor read syscall. Only for regular files and symlinks.<br>
Due to high volume of read syscalls, we strongly advise to disable this feature.
</div>

<h3 id="features-shell_commands_monitoring" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>shell_commands_monitoring</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>shell commands monitoring is enabled</code></p>
</div>

Monitor commands typed in interactive shell sessions (Bash, Zsh, Dash) and the commands to the process context. This allows you to write rules that match based on the shell command that initiated an operation.
</div>

<h3 id="features-shell_commands_monitoring-enabled" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>shell_commands_monitoring<span class="dot">.</span>enabled</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Enable shell command monitoring.<br>
Supported shells: Bash, Zsh, Dash.
</div>

<h3 id="features-network_monitoring" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>network_monitoring</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>network monitoring is enabled</code></p>
</div>

Controls network connection monitoring. <br>
Currently, only TCP connections are supported.
</div>

<h3 id="features-network_monitoring-enabled" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>network_monitoring<span class="dot">.</span>enabled</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Enable network connection monitoring.<br>
Currently, only TCP connections are supported.
</div>

<h3 id="features-anti_tampering" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>anti_tampering</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>disabled</code></p>
</div>

Anti-tampering protects specified processes from being harmed by things like signals and ptrace.<br><br>
Use the <code>-p &lt;pid&gt;</code> commandline flag to specify which processes are protected.<br>
owLSM is automatically protected when the anti-tampering flags are enabled.<br>
Protection is <strong>inherited</strong> by child processes — but only for children created <em>after</em> owLSM has started monitoring.<br><br>
</div>

<h3 id="features-anti_tampering-enabled" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>anti_tampering<span class="dot">.</span>enabled</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>false</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Master switch for anti-tampering. When <code>false</code>, all the anti-tampering features are disabled, and their corresponding eBPF probes aren't attached.
</div>

<h3 id="features-anti_tampering-events-signals" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>anti_tampering<span class="dot">.</span>events<span class="dot">.</span>signals</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>"EXCLUDE_EVENT"</code></p>
<p><strong>Options:</strong> <code>"ALLOW_EVENT"</code>, <code>"BLOCK_EVENT"</code>, <code>"BLOCK_KILL_PROCESS"</code>, <code>"BLOCK_KILL_PROCESS_KILL_PARENT"</code>, <code>"EXCLUDE_EVENT"</code></p>
</div>

This feature defends protected processes from signals.<br>
- Signals that are sent to non-protected processes are ignored by owLSM.<br>
- Signals that are sent by the kernel, from pid 0/1, or from a protected process are ignored by owLSM.<br>
- The rest of the signals that are sent to protected processes are handled and a <code>SIGNAL</code> event is sent (owLSM action depends on the option you specify).<br><br>
<strong>Options</strong> represents the action taken when an unprotected process sends a signal to a protected process.<br>
</div>

<h3 id="features-anti_tampering-events-ptrace" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>anti_tampering<span class="dot">.</span>events<span class="dot">.</span>ptrace</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>"EXCLUDE_EVENT"</code></p>
<p><strong>Options:</strong> <code>"ALLOW_EVENT"</code>, <code>"BLOCK_EVENT"</code>, <code>"BLOCK_KILL_PROCESS"</code>, <code>"BLOCK_KILL_PROCESS_KILL_PARENT"</code>, <code>"EXCLUDE_EVENT"</code></p>
</div>

This feature defends protected processes from ptrace attach (write access).<br>
- ptrace attempts without the <code>PTRACE_MODE_ATTACH</code> are ignored.<br>
- Ptrace attach attempts against non-protected processes are ignored.<br>
- Ptrace attach attempts from the kernel, from pid 0/1, or from a protected process are ignored.<br>
- Other ptrace attach attempts against protected processes are handled and a <code>PTRACE</code> event is emitted (action depends on the option you specify).<br><br>
<strong>Options</strong> represents the action taken when an unprotected process tries to trace a protected process.<br>
</div>

<h3 id="features-kernel_bugs_detection" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>kernel_bugs_detection</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>is enabled by default</code></p>
</div>

Detects known kernel bugs on the host, that may destabilize owLSM features.  
Logs them and possibly disables the affected owlsm features before the eBPF probes are attached (depends on the bug).
</div>

<h3 id="features-kernel_bugs_detection-enabled" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>kernel_bugs_detection<span class="dot">.</span>enabled</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Enable kernel bugs detection.<br>
</div>

<h3 id="features-legacy_exec" class="section-anchor">
  <span class="section-path">features<span class="dot">.</span>legacy_exec</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>false</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Switches exec monitoring back to the legacy hooks.<br><br>
In the past owLSM was blocking exec calls at the first <code>open()</code> call after the execve itself. This was safe as 99.99% of the times the process would call <code>open()</code> before it would even reach the <code>main()</code> of the program. And even for that 0.01%, almost nothing malicious can be done without an <code>open()</code> call.<br>
This allowed us to have a bit more visibility, and block more malicious activity like <a href="https://github.com/Cybereason-Public/owLSM/blob/main/Rules/RuleExamples/ExploitsMitigations/CopyFail-CVE-2026-31431/README.md">copy.fail</a>.<br><br>
However it came with cons as well:<br>
- <code>lsm/open_file</code> hook is called a lot, thus more CPU usage.<br>
- <code>BLOCK_EVENT</code> wasn't effective, you had to use <code>BLOCK_KILL_PROCESS</code> to really "stop" the process.<br><br>
Today we set <code>legacy_exec</code> flag to false on most systems. But both options are great!
</div>

---

<h3 id="userspace" class="section-anchor">
  <span class="section-path">userspace</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
</div>

The `userspace` section configures the userspace component of owLSM.
</div>

<h3 id="userspace-max_events_queue_size" class="section-anchor">
  <span class="section-path">userspace<span class="dot">.</span>max_events_queue_size</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>10000</code></p>
<p><strong>Options:</strong> Integer (1000 - 1000000)</p>
</div>

Maximum events in the processing queue.<br>
Controls the size of the event buffer. Larger values handle burst traffic better but use more memory.
</div>

<h3 id="userspace-output_type" class="section-anchor">
  <span class="section-path">userspace<span class="dot">.</span>output_type</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>"JSON"</code></p>
<p><strong>Options:</strong> <code>"JSON"</code>, <code>"FLATBUFFERS"</code></p>
</div>

Output format for events and errors.<br>
<code>"JSON"</code> — Newline-delimited JSON (one JSON object per line). Human-readable.<br>
<code>"FLATBUFFERS"</code> — Size-prefixed FlatBuffers binary. See <a href="{{ '/events/' | relative_url }}#flatbuffers-output">FlatBuffers output</a> for stream format and schema details.
</div>

<h3 id="userspace-log_level" class="section-anchor">
  <span class="section-path">userspace<span class="dot">.</span>log_level</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>"LOG_LEVEL_INFO"</code></p>
<p><strong>Options:</strong> <code>"LOG_LEVEL_DEBUG"</code>, <code>"LOG_LEVEL_INFO"</code>, <code>"LOG_LEVEL_WARNING"</code>, <code>"LOG_LEVEL_ERROR"</code></p>
</div>

Logging verbosity for userspace.
</div>

<h3 id="userspace-set_limits" class="section-anchor">
  <span class="section-path">userspace<span class="dot">.</span>set_limits</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>true</code></p>
<p><strong>Options:</strong> <code>true</code>, <code>false</code></p>
</div>

Set climits. Should be enabled.
</div>

<h3 id="userspace-log_location" class="section-anchor">
  <span class="section-path">userspace<span class="dot">.</span>log_location</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> Same directory as the owlsm binary (<code>filename: owlsm.log</code>)</p>
<p><strong>Options:</strong> Any writable absolute file path</p>
</div>

owLSM log file absolute path.
</div>

---

<h3 id="kernel" class="section-anchor">
  <span class="section-path">kernel</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>{ log_level: "LOG_LEVEL_WARNING" }</code></p>
<p><strong>Options:</strong> Object containing kernel configuration</p>
</div>

The `kernel` section configures the kernel component of owLSM.
</div>

<h3 id="kernel-log_level" class="section-anchor">
  <span class="section-path">kernel<span class="dot">.</span>log_level</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> <code>"LOG_LEVEL_WARNING"</code></p>
<p><strong>Options:</strong> <code>"LOG_LEVEL_DEBUG"</code>, <code>"LOG_LEVEL_INFO"</code>, <code>"LOG_LEVEL_WARNING"</code>, <code>"LOG_LEVEL_ERROR"</code></p>
</div>

Kernel-side logging verbosity. Keep at `LOG_LEVEL_WARNING` or higher in production for performance.
</div>

---

<h3 id="rules" class="section-anchor">
  <span class="section-path">rules</span>
</h3>

<div class="config-section">
<div class="field-meta">
<p><strong>Required:</strong> false</p>
<p><strong>Default value:</strong> No rules</p>
</div>

The `rules` array.<br>
See <a href="https://github.com/cybereason-labs/owLSM/blob/main/Rules/README.md" class="code-link">How to generate a config with rules</a> in the repo.
 
</div>
