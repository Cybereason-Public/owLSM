Feature: On exec tests

Scenario: allowed_exec
    Given The owLSM process is running
    When I run the command "/usr/bin/ls -l /tmp" sync
    Then I find the event in output in "30" seconds:
        | process.ppid                      | <automation_pid>         |
        | action                            | ALLOW_EVENT              |
        | type                              | EXEC                     |
        | process.file.path                 | <automation_binary_path> |
        | parent_process.file.path          | <automation_binary_path> |
        | parent_process.pid                | <automation_pid>         |
        | parent_process.file.type          | REGULAR_FILE             |
        | data.target.process.file.path     | /usr/bin/ls              |
        | data.target.process.file.filename | ls                       |
        | data.target.process.cmd           | /usr/bin/ls -l /tmp      |
        

Scenario: blocked_exec
    Given The owLSM process is running
    When I run the command "/usr/bin/ls -lAa /tmp" sync and expect it to be blocked
    Then I find the event in output in "30" seconds:
        | process.ppid                    | <automation_pid>         |
        | action                          | BLOCK_EVENT              |
        | type                            | EXEC                     |
        | process.file.path               | <automation_binary_path> |
        | data.target.process.file.path   | /usr/bin/ls              |
        | data.target.process.cmd         | /usr/bin/ls -lAa /tmp    |
        | matched_rule_id                 | 8                        |


Scenario: complex_exec_rule__match_one_event_dont_match_other_events_due_to_not_and_condition
    Given The owLSM process is running
    When I run the command "/usr/bin/echo complex_exec_test" sync and expect it to be blocked
    And I run the command "/usr/bin/echo complex_exec_excluded" sync
    And I run the command "/usr/bin/echo matching_only_2_of" sync
    Then I find the event in output in "30" seconds:
        | process.ppid                  | <automation_pid>                |
        | action                        | BLOCK_EVENT                     |
        | type                          | EXEC                            |
        | process.file.path             | <automation_binary_path>        |
        | data.target.process.file.path | /usr/bin/echo                   |
        | data.target.process.cmd       | /usr/bin/echo complex_exec_test |
        | matched_rule_id               | 2                               |
    And I find the event in output in "10" seconds:
        | action                        | ALLOW_EVENT                         |
        | type                          | EXEC                                |
        | process.file.path             | <automation_binary_path>            |
        | data.target.process.file.path | /usr/bin/echo                       |
        | data.target.process.cmd       | /usr/bin/echo complex_exec_excluded |
        | matched_rule_id               | 0                                   |
    And I find the event in output in "10" seconds:
        | action                        | ALLOW_EVENT                      |
        | type                          | EXEC                             |
        | process.file.path             | <automation_binary_path>         |
        | data.target.process.file.path | /usr/bin/echo                    |
        | data.target.process.cmd       | /usr/bin/echo matching_only_2_of |
        | matched_rule_id               | 0                                |

Scenario: owlsm_exec_captures_cmdline_from_rodata_unmapped_page
    Given The owLSM process is running
    When I run the resource "rodata_exec_all_unmapped" with arguments "" sync
    And I run the resource "rodata_exec_args_unmapped" with arguments "/usr/bin/echo" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                                                                                                                                                                                             |
        | type                              | EXEC                                                                                                                                                                                                                    |
        | process.ppid                      | <automation_pid>                                                                                                                                                                                                        |
        | process.file.filename             | rodata_exec_all_unmapped                                                                                                                                                                                                |
        | process.file.type                 | REGULAR_FILE                                                                                                                                                                                                            |
        | parent_process.pid                | <automation_pid>                                                                                                                                                                                                        |
        | parent_process.file.path          | <automation_binary_path>                                                                                                                                                                                                |
        | parent_process.file.type          | REGULAR_FILE                                                                                                                                                                                                            |
        | data.target.process.file.filename | rodata_exec_args_unmapped                                                                                                                                                                                               |
        | data.target.process.file.type     | REGULAR_FILE                                                                                                                                                                                                            |
        | data.target.process.cmd           | ./rodata_exec_args_unmapped rodata_arg_one a rodata_unmapped_page_argument_three_longer_payload_value short4 fifth_argument_with_medium_length_payload_1234567890 sixth_final_rodata_argument_end_marker_xyz_9876543210 |
        | matched_rule_id                   | 0                                                                                                                                                                                                                       |
    And I find the event in output in "10" seconds:
        | action                            | ALLOW_EVENT                                                                                                                                                                                                  |
        | type                              | EXEC                                                                                                                                                                                                         |
        | process.ppid                      | <automation_pid>                                                                                                                                                                                             |
        | process.file.filename             | rodata_exec_args_unmapped                                                                                                                                                                                    |
        | process.file.type                 | REGULAR_FILE                                                                                                                                                                                                 |
        | parent_process.pid                | <automation_pid>                                                                                                                                                                                             |
        | parent_process.file.path          | <automation_binary_path>                                                                                                                                                                                     |
        | parent_process.file.type          | REGULAR_FILE                                                                                                                                                                                                 |
        | data.target.process.file.path     | /usr/bin/echo                                                                                                                                                                                                |
        | data.target.process.file.filename | echo                                                                                                                                                                                                         |
        | data.target.process.file.type     | REGULAR_FILE                                                                                                                                                                                                 |
        | data.target.process.cmd           | /usr/bin/echo unfaulted_arg_one x second_long_rodata_argument_verifying_full_cmdline_capture_0123456789 tiny4 fifth_rodata_argument_medium_segment_abcdef sixth_rodata_argument_final_tail_marker_9876543210 |
        | matched_rule_id                   | 0                                                                                                                                                                                                            |

Scenario: owlsm_exec_truncates_long_cmdline_from_rodata_unmapped_page
    Given The owLSM process is running
    When I run the resource "rodata_exec_truncated_cmdline" with arguments "" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                                                                                                                                                                                                                                     |
        | type                              | EXEC                                                                                                                                                                                                                                                            |
        | process.ppid                      | <automation_pid>                                                                                                                                                                                                                                                |
        | process.file.filename             | rodata_exec_truncated_cmdline                                                                                                                                                                                                                                   |
        | process.file.type                 | REGULAR_FILE                                                                                                                                                                                                                                                    |
        | parent_process.pid                | <automation_pid>                                                                                                                                                                                                                                                |
        | parent_process.file.path          | <automation_binary_path>                                                                                                                                                                                                                                        |
        | parent_process.file.type          | REGULAR_FILE                                                                                                                                                                                                                                                    |
        | data.target.process.file.path     | /usr/bin/echo                                                                                                                                                                                                                                                   |
        | data.target.process.file.filename | echo                                                                                                                                                                                                                                                            |
        | data.target.process.file.type     | REGULAR_FILE                                                                                                                                                                                                                                                    |
        | data.target.process.cmd           | /usr/bin/echo trunc_rodata_arg_one_alpha_bravo_charlie_delta_0123456789 b trunc_rodata_arg_three_long_payload_section_echo_foxtrot_golf_hotel_india mid4 trunc_rodata_arg_five_crossing_boundary_juliet_kilo_lima_mike_november_oscar_papa_quebec_romeo_sierra_ |
        | matched_rule_id                   | 0                                                                                                                                                                                                                                                               |

Scenario: ia32_compat_exec
    Given The owLSM process is running
    When I run the resource "ia32_compat_exec" with arguments "execve" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                               |
        | type                              | EXEC                                                      |
        | process.ppid                      | <automation_pid>                                          |
        | process.file.filename             | ia32_compat_exec                                          |
        | process.file.type                 | REGULAR_FILE                                              |
        | parent_process.pid                | <automation_pid>                                          |
        | parent_process.file.path          | <automation_binary_path>                                  |
        | parent_process.file.type          | REGULAR_FILE                                              |
        | data.target.process.file.path     | /usr/bin/echo                                             |
        | data.target.process.file.filename | echo                                                      |
        | data.target.process.file.type     | REGULAR_FILE                                              |
        | data.target.process.cmd           | /usr/bin/echo ia32_compat_exec_arg1 ia32_compat_exec_arg2 |
        | matched_rule_id                   | 0                                                         |

Scenario: ia32_compat_execveat
    Given The owLSM process is running
    When I run the resource "ia32_compat_exec" with arguments "execveat" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                                       |
        | type                              | EXEC                                                              |
        | process.ppid                      | <automation_pid>                                                  |
        | process.file.filename             | ia32_compat_exec                                                  |
        | process.file.type                 | REGULAR_FILE                                                      |
        | parent_process.pid                | <automation_pid>                                                  |
        | parent_process.file.path          | <automation_binary_path>                                          |
        | parent_process.file.type          | REGULAR_FILE                                                      |
        | data.target.process.file.path     | /usr/bin/echo                                                     |
        | data.target.process.file.filename | echo                                                              |
        | data.target.process.file.type     | REGULAR_FILE                                                      |
        | data.target.process.cmd           | /usr/bin/echo ia32_compat_execveat_arg1 ia32_compat_execveat_arg2 |
        | matched_rule_id                   | 0                                                                 |

Scenario: arm64_compat_exec
    Given The owLSM process is running
    When I run the resource "arm64_compat_exec" with arguments "execve" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                                 |
        | type                              | EXEC                                                        |
        | process.ppid                      | <automation_pid>                                            |
        | process.file.filename             | arm64_compat_exec                                           |
        | process.file.type                 | REGULAR_FILE                                                |
        | parent_process.pid                | <automation_pid>                                            |
        | parent_process.file.path          | <automation_binary_path>                                    |
        | parent_process.file.type          | REGULAR_FILE                                                |
        | data.target.process.file.path     | /usr/bin/echo                                               |
        | data.target.process.file.filename | echo                                                        |
        | data.target.process.file.type     | REGULAR_FILE                                                |
        | data.target.process.cmd           | /usr/bin/echo arm64_compat_exec_arg1 arm64_compat_exec_arg2 |
        | matched_rule_id                   | 0                                                           |

Scenario: arm64_compat_execveat
    Given The owLSM process is running
    When I run the resource "arm64_compat_exec" with arguments "execveat" sync
    Then I find the event in output in "30" seconds:
        | action                            | ALLOW_EVENT                                                         |
        | type                              | EXEC                                                                |
        | process.ppid                      | <automation_pid>                                                    |
        | process.file.filename             | arm64_compat_exec                                                   |
        | process.file.type                 | REGULAR_FILE                                                        |
        | parent_process.pid                | <automation_pid>                                                    |
        | parent_process.file.path          | <automation_binary_path>                                            |
        | parent_process.file.type          | REGULAR_FILE                                                        |
        | data.target.process.file.path     | /usr/bin/echo                                                       |
        | data.target.process.file.filename | echo                                                                |
        | data.target.process.file.type     | REGULAR_FILE                                                        |
        | data.target.process.cmd           | /usr/bin/echo arm64_compat_execveat_arg1 arm64_compat_execveat_arg2 |
        | matched_rule_id                   | 0                                                                   |

Scenario: exec_with_empty_argv
    Given The owLSM process is running
    When I run the resource "empty_argv_exec" with arguments "" sync
    Then I find the event in output in "10" seconds:
        | action                            | ALLOW_EVENT              |
        | type                              | EXEC                     |
        | process.ppid                      | <automation_pid>         |
        | process.file.filename             | empty_argv_exec          |
        | process.file.type                 | REGULAR_FILE             |
        | parent_process.pid                | <automation_pid>         |
        | parent_process.file.path          | <automation_binary_path> |
        | parent_process.file.type          | REGULAR_FILE             |
        | data.target.process.file.path     | /usr/bin/echo            |
        | data.target.process.file.filename | echo                     |
        | data.target.process.file.type     | REGULAR_FILE             |
        | data.target.process.cmd           |                          |
        | matched_rule_id                   | 0                        |
