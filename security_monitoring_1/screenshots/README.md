# Wazuh lab screenshots (Security Monitoring 1)

Evidence for the HVMC Wazuh monitoring lab: Wazuh 4.14.10 server `192.168.64.6` (Ubuntu VM), Windows 11 endpoint `HVMC-WIN-01`, alerts to Slack `#hvmc-alerts`.
Passwords and the Slack webhook are never shown (hidden or masked). Sample patient data is fake.

| # | Screenshot | Shows | Date |
|---|---|---|---|
| 01 | [01_vm_login.png](01_vm_login.png) | Ubuntu 26.04 lab VM, IP 192.168.64.6 | 19 Nov |
| 02 | [02_vm_resources_check.png](02_vm_resources_check.png) | CPU, memory and disk check before installing | 19 Nov |
| 03 | [03_vm_network_check.png](03_vm_network_check.png) | Network check, Internet reachable | 19 Nov |
| 04 | [04_ssh_key_added.png](04_ssh_key_added.png) | Lab SSH key added (public key) | 19 Nov |
| 05 | [05_ssh_connected_checks.png](05_ssh_connected_checks.png) | Pre-install checks over SSH, DNS problem found | 19 Nov |
| 06 | [06_dns_fix_and_temp_sudo.png](06_dns_fix_and_temp_sudo.png) | DNS fixed, temporary sudo rule for the install | 19 Nov |
| 07 | [07_download_wazuh_installer.png](07_download_wazuh_installer.png) | Wazuh 4.14.10 installer downloaded | 19 Nov |
| 08 | [08_wazuh_services_running.png](08_wazuh_services_running.png) | Manager, indexer, dashboard, Filebeat running | 19 Nov |
| 09 | [09_logcollector_sources.png](09_logcollector_sources.png) | Linux log sources collected, first alerts | 19 Nov |
| 10 | [10_indexer_fixed_cluster_green.png](10_indexer_fixed_cluster_green.png) | Indexer repaired, cluster green | 1 Dec |
| 11 | [11_dashboard_config_restored.png](11_dashboard_config_restored.png) | Dashboard config restored, HTTPS 443 | 1 Dec |
| 12 | [12_default_passwords_changed.png](12_default_passwords_changed.png) | Default passwords replaced (values hidden) | 1 Dec |
| 13 | [13_test_alert_ssh_invalid_user.png](13_test_alert_ssh_invalid_user.png) | Failed SSH login alert, rule 5710 | 1 Dec |
| 14 | [14_ufw_firewall_and_ports.png](14_ufw_firewall_and_ports.png) | UFW firewall rules and listening ports | 1 Dec |
| 15 | [15_dashboard_home.png](15_dashboard_home.png) | Wazuh dashboard overview | 1 Dec |
| 16 | [16_threat_hunting_alert_5710.png](16_threat_hunting_alert_5710.png) | Threat Hunting, rule.id:5710 | 1 Dec |
| 17 | [17_alert_5710_details_panel.png](17_alert_5710_details_panel.png) | Alert details: source IP, user, log line | 1 Dec |
| 18 | [18_alert_5710_full_document.png](18_alert_5710_full_document.png) | Full alert document | 1 Dec |
| 19 | [19_alert_5710_mitre_compliance.png](19_alert_5710_mitre_compliance.png) | MITRE, HIPAA, NIST, PCI mapping | 1 Dec |
| 20 | [20_ossec_conf_key_sections.png](20_ossec_conf_key_sections.png) | Manager config ossec.conf (key sections) | 1 Dec |
| 21 | [21_custom_rules_local_rules_xml.png](21_custom_rules_local_rules_xml.png) | Custom rules 100110, 100120, 100121 | 1 Dec |
| 22 | [22_custom_decoder_and_logtest.png](22_custom_decoder_and_logtest.png) | Custom UFW decoder tested with wazuh-logtest | 1 Dec |
| 23 | [23_fim_config_ephi_folder.png](23_fim_config_ephi_folder.png) | Real-time FIM on /srv/hvmc_ehr | 1 Dec |
| 24 | [24_rule_100110_file_access_triggered.png](24_rule_100110_file_access_triggered.png) | File access rule 100110 triggered | 1 Dec |
| 25 | [25_rule_100121_port_scan_triggered.png](25_rule_100121_port_scan_triggered.png) | Port scan rule 100121 triggered | 1 Dec |
| 26 | [26_slack_channel_wazuh_integration_added.png](26_slack_channel_wazuh_integration_added.png) | Wazuh integration added to Slack #hvmc-alerts | 1 Dec |
| 27 | [27_slack_alert_100110_ephi_file_change.png](27_slack_alert_100110_ephi_file_change.png) | Slack alert: ePHI file change | 1 Dec |
| 28 | [28_slack_alert_100121_port_scan.png](28_slack_alert_100121_port_scan.png) | Slack alert: port scan | 1 Dec |
| 29 | [29_alert_routing_slack_integration.png](29_alert_routing_slack_integration.png) | Slack integration config (masked) and routing table | 1 Dec |
| 30 | [30_utm_windows_iso_and_drivers.png](30_utm_windows_iso_and_drivers.png) | UTM: Windows 11 VM with drivers | 1 Dec |
| 31 | [31_utm_hvmc_win_01_summary.png](31_utm_hvmc_win_01_summary.png) | HVMC-WIN-01 VM summary | 1 Dec |
| 32 | [32_utm_hvmc_win_01_created.png](32_utm_hvmc_win_01_created.png) | HVMC-WIN-01 created on the Shared network | 1 Dec |
| 33 | [33_windows_setup_online.png](33_windows_setup_online.png) | Windows setup online (network working) | 1 Dec |

Reports: [02 Host log collection (19 Nov)](../02_Security_Monitoring_1_Host_Log_Collection_Wazuh.pdf) · [03 Wazuh lab work (1 Dec)](../03_Security_Monitoring_1_Wazuh_Lab_Work_2026-12-01.pdf)
