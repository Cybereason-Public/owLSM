Feature: owlsm pod network

Scenario: pod to pod tcp by pod ip
    Given owlsm is deployed cluster wide
    And I deploy the manifest "pod_to_pod_tcp.yaml"
    When I connect from pod "tcp_client" to pod "tcp_server" on port "18080"
    Then I find the event in output in "30" seconds:
        | type                          | NETWORK                       |
        | action                        | ALLOW_EVENT                   |
        | process.file.filename         | nc                            |
        | process.cmd                   | nc -w 2 <tcp_server_ip> 18080 |
        | data.network.direction        | OUTGOING                      |
        | data.network.protocol         | 6                             |
        | data.network.ip_type          | 2                             |
        | data.network.destination_port | 18080                         |
        | data.network.destination_ip   | <tcp_server_ip>               |
        | data.network.source_ip        | <tcp_client_ip>               |
        | kubernetes.host_event         | False                         |
        | kubernetes.node_name          | <main_node_name>              |
        | kubernetes.pod_name           | <tcp_client_name>             |
        | kubernetes.pod_namespace      | <tcp_client_namespace>        |
        | kubernetes.pod_uid            | <tcp_client_uid>              |
        | kubernetes.pod_labels.app     | <tcp_client_label_app>        |
        | kubernetes.container_id       | <tcp_client_container_id>     |
    And I find the event in output in "30" seconds:
        | type                          | NETWORK                   |
        | action                        | ALLOW_EVENT               |
        | process.file.filename         | nc                        |
        | process.cmd                   | nc -l -p 18080            |
        | data.network.direction        | INCOMING                  |
        | data.network.protocol         | 6                         |
        | data.network.ip_type          | 2                         |
        | data.network.destination_port | 18080                     |
        | data.network.destination_ip   | <tcp_server_ip>           |
        | data.network.source_ip        | <tcp_client_ip>           |
        | kubernetes.host_event         | False                     |
        | kubernetes.node_name          | <main_node_name>          |
        | kubernetes.pod_name           | <tcp_server_name>         |
        | kubernetes.pod_namespace      | <tcp_server_namespace>    |
        | kubernetes.pod_uid            | <tcp_server_uid>          |
        | kubernetes.pod_labels.app     | <tcp_server_label_app>    |
        | kubernetes.container_id       | <tcp_server_container_id> |


Scenario: pod to service tcp by cluster ip
    Given owlsm is deployed cluster wide
    And I deploy the manifest "pod_to_service_tcp.yaml"
    When I connect from pod "tcp_svc_client" to service "tcp_svc" on port "18081"
    Then I find the event in output in "30" seconds:
        | type                          | NETWORK                            |
        | action                        | ALLOW_EVENT                        |
        | process.file.filename         | nc                                 |
        | process.cmd                   | nc -w 2 <tcp_svc_cluster_ip> 18081 |
        | data.network.direction        | OUTGOING                           |
        | data.network.protocol         | 6                                  |
        | data.network.ip_type          | 2                                  |
        | data.network.destination_port | 18081                              |
        | data.network.destination_ip   | <tcp_svc_cluster_ip>               |
        | data.network.source_ip        | <tcp_svc_client_ip>                |
        | kubernetes.host_event         | False                              |
        | kubernetes.node_name          | <main_node_name>                   |
        | kubernetes.pod_name           | <tcp_svc_client_name>              |
        | kubernetes.pod_namespace      | <tcp_svc_client_namespace>         |
        | kubernetes.pod_uid            | <tcp_svc_client_uid>               |
        | kubernetes.pod_labels.app     | <tcp_svc_client_label_app>         |
        | kubernetes.container_id       | <tcp_svc_client_container_id>      |
    And I find the event in output in "30" seconds:
        | type                          | NETWORK                       |
        | action                        | ALLOW_EVENT                   |
        | process.file.filename         | nc                            |
        | process.cmd                   | nc -l -p 18080                |
        | data.network.direction        | INCOMING                      |
        | data.network.protocol         | 6                             |
        | data.network.ip_type          | 2                             |
        | data.network.destination_port | 18080                         |
        | data.network.destination_ip   | <tcp_svc_server_ip>           |
        | data.network.source_ip        | <tcp_svc_client_ip>           |
        | kubernetes.host_event         | False                         |
        | kubernetes.node_name          | <main_node_name>              |
        | kubernetes.pod_name           | <tcp_svc_server_name>         |
        | kubernetes.pod_namespace      | <tcp_svc_server_namespace>    |
        | kubernetes.pod_uid            | <tcp_svc_server_uid>          |
        | kubernetes.pod_labels.app     | <tcp_svc_server_label_app>    |
        | kubernetes.container_id       | <tcp_svc_server_container_id> |


Scenario: pod to node tcp by node ip
    Given owlsm is deployed cluster wide
    And I start a TCP listener on main_node on port "18082"
    When I connect from pod "test_pod" to main_node on port "18082"
    Then I find the event in output in "30" seconds:
        | type                          | NETWORK                      |
        | action                        | ALLOW_EVENT                  |
        | process.file.filename         | nc                           |
        | process.cmd                   | nc -w 2 <main_node_ip> 18082 |
        | data.network.direction        | OUTGOING                     |
        | data.network.protocol         | 6                            |
        | data.network.ip_type          | 2                            |
        | data.network.destination_port | 18082                        |
        | data.network.destination_ip   | <main_node_ip>               |
        | data.network.source_ip        | <test_pod_ip>                |
        | kubernetes.host_event         | False                        |
        | kubernetes.node_name          | <main_node_name>             |
        | kubernetes.pod_name           | <test_pod_name>              |
        | kubernetes.pod_namespace      | <test_pod_namespace>         |
        | kubernetes.pod_uid            | <test_pod_uid>               |
        | kubernetes.pod_labels.app     | <test_pod_label_app>         |
        | kubernetes.container_id       | <test_pod_container_id>      |
    And I find the event in output in "30" seconds:
        | type                          | NETWORK                           |
        | action                        | ALLOW_EVENT                       |
        | process.cmd                   | python3 /tmp/owlsm-node-listen.py |
        | data.network.direction        | INCOMING                          |
        | data.network.protocol         | 6                                 |
        | data.network.ip_type          | 2                                 |
        | data.network.destination_port | 18082                             |
        | data.network.destination_ip   | <main_node_ip>                    |
        | data.network.source_ip        | <test_pod_ip>                     |
        | kubernetes.host_event         | True                              |
        | kubernetes.node_name          | <main_node_name>                  |
        | kubernetes.pod_name           | None                              |
        | kubernetes.pod_namespace      | None                              |
        | kubernetes.pod_uid            | None                              |
        | kubernetes.container_id       | None                              |
    And I stop the TCP listener on main_node


Scenario: host network pod tcp to node
    Given owlsm is deployed cluster wide
    And I deploy the manifest "host_network_pod_tcp.yaml"
    And I start a TCP listener on main_node on port "18083"
    When I connect from pod "tcp_hostnet_client" to main_node on port "18083"
    Then I find the event in output in "30" seconds:
        | type                          | NETWORK                           |
        | action                        | ALLOW_EVENT                       |
        | process.file.filename         | nc                                |
        | process.cmd                   | nc -w 2 <main_node_ip> 18083      |
        | data.network.direction        | OUTGOING                          |
        | data.network.protocol         | 6                                 |
        | data.network.ip_type          | 2                                 |
        | data.network.destination_port | 18083                             |
        | data.network.destination_ip   | <main_node_ip>                    |
        | data.network.source_ip        | <main_node_ip>                    |
        | kubernetes.host_event         | False                             |
        | kubernetes.node_name          | <main_node_name>                  |
        | kubernetes.pod_name           | <tcp_hostnet_client_name>         |
        | kubernetes.pod_namespace      | <tcp_hostnet_client_namespace>    |
        | kubernetes.pod_uid            | <tcp_hostnet_client_uid>          |
        | kubernetes.pod_labels.app     | <tcp_hostnet_client_label_app>    |
        | kubernetes.container_id       | <tcp_hostnet_client_container_id> |
    And I find the event in output in "30" seconds:
        | type                          | NETWORK                           |
        | action                        | ALLOW_EVENT                       |
        | process.cmd                   | python3 /tmp/owlsm-node-listen.py |
        | data.network.direction        | INCOMING                          |
        | data.network.protocol         | 6                                 |
        | data.network.ip_type          | 2                                 |
        | data.network.destination_port | 18083                             |
        | data.network.destination_ip   | <main_node_ip>                    |
        | data.network.source_ip        | <main_node_ip>                    |
        | kubernetes.host_event         | True                              |
        | kubernetes.node_name          | <main_node_name>                  |
        | kubernetes.pod_name           | None                              |
        | kubernetes.pod_namespace      | None                              |
        | kubernetes.pod_uid            | None                              |
        | kubernetes.container_id       | None                              |
    And I stop the TCP listener on main_node
