import {
  BackToTop,
  Bars,
  Button,
  Callout,
  CodeBlock,
  Columns,
  Equation,
  Frac,
  Grid,
  Input,
  LinkCards,
  Metrics,
  Page,
  Paren,
  Pie,
  Properties,
  Section,
  Segmented,
  Select,
  Table,
  TableOfContents,
  Text,
  Toggle,
  useGrokTheme,
  useMemo,
  useState,
} from "./kit";

import type { ChangeEvent, CSSProperties } from "react";

// Live threat-intelligence snapshots fetched 2026-12-29
const KEV_META = {
  catalogVersion: "2026.12.29",
  dateReleasedPt: "2026-12-29 9:48 AM PT",
  totalCatalogCount: 1874,
  embeddedCount: 110,
};

const EPSS_META = {
  snapshotDate: "2026-12-29",
  embeddedCount: 148,
};

// v: vendor, p: product, d: dateAdded, r: knownRansomwareCampaignUse
const KEV_SNAPSHOT: Record<string, { v: string; p: string; d: string; r: boolean }> = {"CVE-2026-161211":{"v":"Validator","p":"Nu.Validator","d":"2026-12-29","r":false},"CVE-2026-52728":{"v":"pluginsGLPI","p":"GenericObject","d":"2026-12-29","r":false},"CVE-2020-15175":{"v":"GLPI Project / Teclib","p":"GLPI","d":"2026-12-29","r":false},"CVE-2026-149358":{"v":"CAREL","p":"boss Supervisors","d":"2026-12-29","r":false},"CVE-2026-152654":{"v":"SonicWall","p":"SMA1000 Appliances","d":"2026-12-28","r":false},"CVE-2026-139968":{"v":"Six Apart","p":"Movable Type","d":"2026-12-28","r":false},"CVE-2026-155261":{"v":"Rocket Software","p":"Rocket Terminal Emulator","d":"2026-12-28","r":false},"CVE-2026-156442":{"v":"Quantum","p":"CatDV","d":"2026-12-23","r":false},"CVE-2026-156441":{"v":"Quantum","p":"CatDV","d":"2026-12-23","r":false},"CVE-2026-125615":{"v":"Six Apart","p":"Movable Type","d":"2026-12-23","r":false},"CVE-2026-144980":{"v":"Six Apart","p":"Movable Type","d":"2026-12-23","r":false},"CVE-2026-138442":{"v":"ServiceNow","p":"ServiceNow AI Platform","d":"2026-12-22","r":false},"CVE-2026-145459":{"v":"Apple","p":"iOS and iPadOS","d":"2026-12-22","r":false},"CVE-2026-152070":{"v":"Acronis","p":"Acronis Backup","d":"2026-12-18","r":false},"CVE-2026-152079":{"v":"Acronis","p":"Acronis Backup","d":"2026-12-18","r":false},"CVE-2026-146888":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-146879":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-146868":{"v":"Mitel","p":"MiCollab and MiVoice","d":"2026-12-18","r":false},"CVE-2026-146859":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-146857":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-155117":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-155111":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-155112":{"v":"Mitel","p":"MiCollab","d":"2026-12-18","r":false},"CVE-2026-151754":{"v":"Barracuda Networks","p":"Email Security Gateway (ESG)","d":"2026-12-17","r":false},"CVE-2026-154269":{"v":"Drupal","p":"Core","d":"2026-12-17","r":false},"CVE-2025-20281":{"v":"Cisco","p":"Identity Services Engine","d":"2025-07-28","r":false},"CVE-2025-53770":{"v":"Microsoft","p":"SharePoint","d":"2025-07-20","r":true},"CVE-2025-32433":{"v":"Erlang","p":"Erlang/OTP","d":"2025-06-09","r":false},"CVE-2025-31324":{"v":"SAP","p":"NetWeaver","d":"2025-04-29","r":true},"CVE-2025-22457":{"v":"Ivanti","p":"Connect Secure, Policy Secure, and ZTA Gateways","d":"2025-04-04","r":true},"CVE-2025-24813":{"v":"Apache","p":"Tomcat","d":"2025-04-01","r":false},"CVE-2024-21413":{"v":"Microsoft","p":"Office Outlook","d":"2025-02-06","r":false},"CVE-2025-21333":{"v":"Microsoft","p":"Windows","d":"2025-01-14","r":false},"CVE-2024-55591":{"v":"Fortinet","p":"FortiOS and FortiProxy","d":"2025-01-14","r":true},"CVE-2025-0282":{"v":"Ivanti","p":"Connect Secure, Policy Secure, and ZTA Gateways","d":"2025-01-08","r":true},"CVE-2024-50623":{"v":"Cleo","p":"Multiple Products","d":"2024-12-13","r":true},"CVE-2024-38812":{"v":"VMware","p":"vCenter Server","d":"2024-11-20","r":false},"CVE-2024-9474":{"v":"Palo Alto Networks","p":"PAN-OS","d":"2024-11-18","r":true},"CVE-2024-0012":{"v":"Palo Alto Networks","p":"PAN-OS","d":"2024-11-18","r":true},"CVE-2024-47575":{"v":"Fortinet","p":"FortiManager","d":"2024-10-23","r":false},"CVE-2024-40711":{"v":"Veeam","p":"Backup & Replication","d":"2024-10-17","r":true},"CVE-2024-23897":{"v":"Jenkins","p":"Jenkins Command Line Interface (CLI)","d":"2024-08-19","r":true},"CVE-2024-38112":{"v":"Microsoft","p":"Windows","d":"2024-07-09","r":false},"CVE-2024-4577":{"v":"PHP Group","p":"PHP","d":"2024-06-12","r":true},"CVE-2024-20359":{"v":"Cisco","p":"Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)","d":"2024-04-24","r":false},"CVE-2024-20353":{"v":"Cisco","p":"Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)","d":"2024-04-24","r":false},"CVE-2024-3400":{"v":"Palo Alto Networks","p":"PAN-OS","d":"2024-04-12","r":true},"CVE-2024-27198":{"v":"JetBrains","p":"TeamCity","d":"2024-03-07","r":true},"CVE-2024-1709":{"v":"ConnectWise","p":"ScreenConnect","d":"2024-02-22","r":true},"CVE-2024-21412":{"v":"Microsoft","p":"Windows","d":"2024-02-13","r":true},"CVE-2024-21762":{"v":"Fortinet","p":"FortiOS","d":"2024-02-09","r":true},"CVE-2023-46805":{"v":"Ivanti","p":"Connect Secure and Policy Secure","d":"2024-01-10","r":true},"CVE-2024-21887":{"v":"Ivanti","p":"Connect Secure and Policy Secure","d":"2024-01-10","r":true},"CVE-2023-49103":{"v":"ownCloud","p":"ownCloud graphapi","d":"2023-11-30","r":false},"CVE-2023-46604":{"v":"Apache","p":"ActiveMQ","d":"2023-11-02","r":true},"CVE-2023-20273":{"v":"Cisco","p":"Cisco IOS XE Web UI","d":"2023-10-23","r":false},"CVE-2023-4966":{"v":"Citrix","p":"NetScaler ADC and NetScaler Gateway","d":"2023-10-18","r":true},"CVE-2023-20198":{"v":"Cisco","p":"IOS XE Web UI","d":"2023-10-16","r":false},"CVE-2023-44487":{"v":"IETF","p":"HTTP/2","d":"2023-10-10","r":false},"CVE-2023-22515":{"v":"Atlassian","p":"Confluence Data Center and Server","d":"2023-10-05","r":true},"CVE-2023-42793":{"v":"JetBrains","p":"TeamCity","d":"2023-10-04","r":true},"CVE-2023-3519":{"v":"Citrix","p":"NetScaler ADC and NetScaler Gateway","d":"2023-07-19","r":true},"CVE-2023-36884":{"v":"Microsoft","p":"Windows","d":"2023-07-17","r":true},"CVE-2023-27997":{"v":"Fortinet","p":"FortiOS and FortiProxy SSL-VPN","d":"2023-06-13","r":true},"CVE-2023-34362":{"v":"Progress","p":"MOVEit Transfer","d":"2023-06-02","r":true},"CVE-2023-2868":{"v":"Barracuda Networks","p":"Email Security Gateway (ESG) Appliance","d":"2023-05-26","r":false},"CVE-2023-23397":{"v":"Microsoft","p":"Office","d":"2023-03-14","r":false},"CVE-2022-47966":{"v":"Zoho","p":"ManageEngine","d":"2023-01-23","r":true},"CVE-2022-41082":{"v":"Microsoft","p":"Exchange Server","d":"2022-09-30","r":true},"CVE-2022-41040":{"v":"Microsoft","p":"Exchange Server","d":"2022-09-30","r":true},"CVE-2022-27925":{"v":"Synacor","p":"Zimbra Collaboration Suite (ZCS)","d":"2022-08-11","r":true},"CVE-2022-30190":{"v":"Microsoft","p":"Windows","d":"2022-06-14","r":true},"CVE-2022-26134":{"v":"Atlassian","p":"Confluence Server/Data Center","d":"2022-06-02","r":true},"CVE-2022-1388":{"v":"F5","p":"BIG-IP","d":"2022-05-10","r":true},"CVE-2022-22965":{"v":"VMware","p":"Spring Framework","d":"2022-04-04","r":false},"CVE-2017-0144":{"v":"Microsoft","p":"SMBv1","d":"2022-02-10","r":true},"CVE-2021-44228":{"v":"Apache","p":"Log4j2","d":"2021-12-10","r":true},"CVE-2019-19781":{"v":"Citrix","p":"Application Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance","d":"2021-11-03","r":true},"CVE-2020-5902":{"v":"F5","p":"BIG-IP","d":"2021-11-03","r":true},"CVE-2021-34473":{"v":"Microsoft","p":"Exchange Server","d":"2021-11-03","r":true},"CVE-2021-34527":{"v":"Microsoft","p":"Windows","d":"2021-11-03","r":true},"CVE-2021-40444":{"v":"Microsoft","p":"MSHTML","d":"2021-11-03","r":true},"CVE-2020-1472":{"v":"Microsoft","p":"Netlogon","d":"2021-11-03","r":true},"CVE-2021-26855":{"v":"Microsoft","p":"Exchange Server","d":"2021-11-03","r":true},"CVE-2021-21972":{"v":"VMware","p":"vCenter Server","d":"2021-11-03","r":true},"CVE-2024-3157":{"v":"Google","p":"Chromium","d":"2026-12-16","r":false},"CVE-2026-120017":{"v":"SAP","p":"NetWeaver AS ABAP and ABAP Platform","d":"2026-12-16","r":false},"CVE-2026-41225":{"v":"F5","p":"BIG-IP","d":"2026-12-16","r":false},"CVE-2025-54249":{"v":"Adobe","p":"Experience Manager","d":"2026-12-16","r":false},"CVE-2024-38474":{"v":"Apache","p":"HTTP Server","d":"2026-12-16","r":false},"CVE-2023-45648":{"v":"Apache","p":"Tomcat","d":"2026-12-16","r":false},"CVE-2022-0342":{"v":"Zyxel","p":"Multiple Firewalls","d":"2026-12-16","r":false},"CVE-2026-142383":{"v":"Fortinet","p":"FortiWeb","d":"2026-12-16","r":false},"CVE-2026-131524":{"v":"Cisco","p":"Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software","d":"2026-12-16","r":false},"CVE-2026-145705":{"v":"Microsoft","p":"Windows","d":"2026-12-16","r":false},"CVE-2026-123903":{"v":"Broadcom","p":"VMware vCenter Server","d":"2026-12-15","r":false},"CVE-2026-147577":{"v":"Fortinet","p":"FortiAnalyzer and FortiManager","d":"2026-12-10","r":false},"CVE-2026-0342":{"v":"Palo Alto Networks","p":"PAN-OS","d":"2026-12-10","r":false},"CVE-2026-105519":{"v":"Microsoft","p":"Windows","d":"2026-12-10","r":false},"CVE-2026-52910":{"v":"Linux","p":"Kernel","d":"2026-12-09","r":false},"CVE-2026-142748":{"v":"Microsoft","p":".NET Framework","d":"2026-12-09","r":true},"CVE-2026-145717":{"v":"F5","p":"BIG-IP APM","d":"2026-12-09","r":false},"CVE-2026-144435":{"v":"F5","p":"AI Guardrails and Red Team","d":"2026-12-09","r":false},"CVE-2026-131530":{"v":"Cisco","p":"Secure Email Gateway","d":"2026-12-09","r":false},"CVE-2026-145693":{"v":"Microsoft","p":"Exchange Server","d":"2026-12-07","r":false},"CVE-2026-139934":{"v":"Microsoft","p":"Azure API Management (APIM)","d":"2026-12-04","r":false},"CVE-2026-129448":{"v":"Apache","p":"Roller","d":"2026-11-20","r":false},"CVE-2026-123890":{"v":"Broadcom","p":"VMware vCenter","d":"2026-11-20","r":false},"CVE-2025-42884":{"v":"SAP","p":"NetWeaver","d":"2026-11-20","r":false},"CVE-2026-76466":{"v":"Cisco","p":"Expressway Series","d":"2026-11-20","r":false}};

// [epss probability (0-1), percentile (0-1)]
const EPSS_SNAPSHOT: Record<string, [number, number]> = {"CVE-2026-52728":[0.0069,0.5423],"CVE-2026-161211":[0.0295,0.8799],"CVE-2026-156442":[0.0217,0.8341],"CVE-2026-156441":[0.0303,0.8829],"CVE-2026-155261":[0.014,0.7406],"CVE-2026-155117":[0.0057,0.4844],"CVE-2026-155112":[0.0313,0.8863],"CVE-2026-155111":[0.0174,0.7911],"CVE-2026-154269":[0.2396,0.9796],"CVE-2026-152654":[0.0267,0.8664],"CVE-2026-152079":[0.0317,0.8879],"CVE-2026-152070":[0.0092,0.6208],"CVE-2026-151754":[0.0726,0.9467],"CVE-2026-146888":[0.0384,0.9074],"CVE-2026-146879":[0.0138,0.7371],"CVE-2026-146868":[0.0245,0.8536],"CVE-2026-146859":[0.0556,0.9329],"CVE-2026-146857":[0.0163,0.7778],"CVE-2026-145459":[0.0184,0.8024],"CVE-2026-144980":[0.013,0.7213],"CVE-2026-139968":[0.0881,0.9546],"CVE-2026-138442":[0.0333,0.8932],"CVE-2026-125615":[0.8246,0.9968],"CVE-2025-53770":[1,0.9999],"CVE-2025-32433":[0.9879,0.9993],"CVE-2025-31324":[0.9966,0.9995],"CVE-2025-22457":[0.9998,0.9998],"CVE-2025-20281":[0.9781,0.999],"CVE-2020-15175":[0.6986,0.994],"CVE-2025-24813":[0.9975,0.9995],"CVE-2025-21333":[0.1007,0.9589],"CVE-2025-0282":[0.9998,0.9998],"CVE-2024-9474":[0.9377,0.9984],"CVE-2024-55591":[0.961,0.9988],"CVE-2024-50623":[0.9861,0.9992],"CVE-2024-47575":[0.9632,0.9988],"CVE-2024-4577":[0.9998,0.9998],"CVE-2024-40711":[0.9794,0.9991],"CVE-2024-38812":[0.5457,0.9907],"CVE-2024-38112":[0.8435,0.9971],"CVE-2024-3400":[1,1],"CVE-2024-27198":[0.9996,0.9998],"CVE-2024-23897":[1,1],"CVE-2024-21887":[1,1],"CVE-2024-21762":[0.8567,0.9973],"CVE-2024-21413":[0.9466,0.9986],"CVE-2024-21412":[0.9941,0.9994],"CVE-2024-20359":[0.1943,0.9752],"CVE-2024-20353":[0.9424,0.9985],"CVE-2024-1709":[0.9998,0.9998],"CVE-2024-0012":[0.9984,0.9996],"CVE-2023-4966":[1,1],"CVE-2023-49103":[0.7882,0.9961],"CVE-2023-46805":[0.9998,0.9998],"CVE-2023-46604":[0.9999,0.9999],"CVE-2023-44487":[1,1],"CVE-2023-22515":[1,0.9999],"CVE-2023-20273":[0.9294,0.9983],"CVE-2023-20198":[0.9978,0.9996],"CVE-2026-41225":[0.0086,0.6038],"CVE-2026-120017":[0.0129,0.7187],"CVE-2025-54249":[0.2887,0.9825],"CVE-2024-38474":[0.0502,0.9272],"CVE-2024-3157":[0.0189,0.8085],"CVE-2023-42793":[0.9999,0.9998],"CVE-2023-36884":[0.9944,0.9994],"CVE-2023-3519":[0.9975,0.9995],"CVE-2023-34362":[0.9993,0.9997],"CVE-2023-2868":[0.8843,0.9978],"CVE-2023-27997":[0.8675,0.9975],"CVE-2023-23397":[0.985,0.9992],"CVE-2022-47966":[0.9975,0.9995],"CVE-2022-41082":[1,0.9999],"CVE-2022-41040":[0.9997,0.9998],"CVE-2022-30190":[0.9849,0.9992],"CVE-2022-27925":[0.9868,0.9992],"CVE-2022-26134":[1,0.9999],"CVE-2022-22965":[0.9964,0.9995],"CVE-2022-1388":[0.9995,0.9998],"CVE-2021-44228":[1,1],"CVE-2021-40444":[0.9784,0.9991],"CVE-2021-34527":[0.9979,0.9996],"CVE-2021-34473":[1,1],"CVE-2021-26855":[1,0.9999],"CVE-2021-21972":[0.9987,0.9996],"CVE-2020-5902":[1,1],"CVE-2020-1472":[0.9939,0.9994],"CVE-2019-19781":[1,1],"CVE-2017-0144":[0.9931,0.9994],"CVE-2026-76466":[0.1893,0.9746],"CVE-2026-52910":[0.0067,0.5348],"CVE-2026-147577":[0.1242,0.9644],"CVE-2026-145717":[0.2149,0.9775],"CVE-2026-145705":[0.8079,0.9964],"CVE-2026-145693":[0.3738,0.9861],"CVE-2026-144435":[0.051,0.9283],"CVE-2026-142748":[0.9984,0.9996],"CVE-2026-142383":[0.7819,0.9959],"CVE-2026-139934":[0.1168,0.9629],"CVE-2026-131530":[0.1192,0.9634],"CVE-2026-131524":[0.1547,0.9699],"CVE-2026-129448":[0.6218,0.9922],"CVE-2026-123903":[0.8314,0.9969],"CVE-2026-123890":[0.7464,0.9952],"CVE-2026-105519":[0.9856,0.9992],"CVE-2026-0342":[0.051,0.9283],"CVE-2025-42884":[0.0138,0.7378],"CVE-2024-6387":[0.9954,0.9994],"CVE-2024-45337":[0.0365,0.9026],"CVE-2024-3094":[0.909,0.9981],"CVE-2024-24790":[0.0195,0.815],"CVE-2024-21626":[0.1908,0.9747],"CVE-2023-4863":[0.9998,0.9998],"CVE-2023-45648":[0.3656,0.9858],"CVE-2023-38545":[0.7832,0.996],"CVE-2023-0286":[0.5985,0.9918],"CVE-2022-3602":[0.903,0.998],"CVE-2022-0778":[0.7235,0.9946],"CVE-2022-0342":[0.9984,0.9996],"CVE-2024-7348":[0.0157,0.768],"CVE-2024-5535":[0.0625,0.9394],"CVE-2024-49039":[0.1687,0.9723],"CVE-2024-4741":[0.0328,0.8916],"CVE-2024-43451":[0.8427,0.997],"CVE-2024-41110":[0.165,0.9717],"CVE-2024-38816":[0.2126,0.9773],"CVE-2024-38476":[0.4161,0.9876],"CVE-2024-38475":[0.9995,0.9998],"CVE-2024-38200":[0.2196,0.9779],"CVE-2024-38077":[0.8423,0.997],"CVE-2024-38063":[0.7215,0.9946],"CVE-2024-2961":[0.8833,0.9978],"CVE-2024-27322":[0.2344,0.9791],"CVE-2024-2511":[0.593,0.9917],"CVE-2024-22243":[0.0397,0.9105],"CVE-2024-21733":[0.1429,0.968],"CVE-2024-20931":[0.5968,0.9918],"CVE-2024-10976":[0.0077,0.5741],"CVE-2024-1086":[0.2846,0.9823],"CVE-2023-4911":[0.6377,0.9926],"CVE-2023-46747":[0.9671,0.9988],"CVE-2023-46589":[0.0347,0.8975],"CVE-2023-45802":[0.0317,0.8878],"CVE-2023-34035":[0.0066,0.5304],"CVE-2023-32233":[0.1335,0.9663],"CVE-2023-29357":[0.9999,0.9998],"CVE-2023-28432":[0.8396,0.997],"CVE-2022-42889":[0.9993,0.9997]};

const EXAMPLE_CSV = "CVE,Host,CVSS,First Detected,Status,Asset Criticality,Internet Facing,Title\nCVE-2025-22457,vpn-gw-01.bank.local,9.8,2026-12-18,Open,High,Yes,Ivanti Connect Secure stack buffer overflow\nCVE-2025-0282,vpn-gw-01.bank.local,9.0,2026-12-10,Open,High,Yes,Ivanti Connect Secure unauthenticated RCE\nCVE-2024-55591,fw-edge-01.bank.local,9.8,2026-12-20,Open,High,Yes,FortiOS authentication bypass on management interface\nCVE-2024-0012,fw-edge-02.bank.local,9.8,2026-12-15,Open,High,Yes,PAN-OS management web interface auth bypass\nCVE-2024-9474,fw-edge-02.bank.local,7.2,2026-12-15,Open,High,Yes,PAN-OS privilege escalation in management UI\nCVE-2024-3400,fw-edge-02.bank.local,10.0,2026-11-28,Risk Accepted,High,Yes,PAN-OS GlobalProtect command injection (compensating ACL)\nCVE-2026-152654,vpn-dr-01.bank.local,8.8,2026-12-28,Open,High,Yes,SonicWall SMA1000 appliance vulnerability\nCVE-2024-6387,dmz-web-01.bank.local,8.1,2026-12-02,Open,High,Yes,OpenSSH regreSSHion signal handler race condition\nCVE-2024-38475,dmz-web-01.bank.local,9.1,2026-11-18,Open,High,Yes,Apache HTTP Server mod_rewrite path escaping flaw\nCVE-2024-38476,dmz-web-02.bank.local,7.5,2026-11-22,Open,High,Yes,Apache HTTP Server backend response handler confusion\nCVE-2023-45802,dmz-web-02.bank.local,5.9,2026-10-12,Open,High,Yes,Apache HTTP Server HTTP/2 stream reset memory exhaustion\nCVE-2023-46747,adc-lb-01.bank.local,9.8,2026-12-05,Open,High,Yes,F5 BIG-IP TMUI unauthenticated RCE\nCVE-2023-4966,adc-lb-01.bank.local,9.4,2026-11-15,Exception,High,Yes,Citrix Bleed legacy VIP pending decommission Jan 15\nCVE-2024-4577,portal-ext-01.bank.local,9.8,2026-12-23,Open,Medium,Yes,PHP CGI argument injection\nCVE-2023-38545,portal-ext-01.bank.local,9.8,2026-10-20,Open,Medium,Yes,curl SOCKS5 heap buffer overflow\nCVE-2025-53770,sp-intranet-01.bank.local,9.8,2026-12-12,Open,High,No,Microsoft SharePoint unsafe deserialization RCE\nCVE-2023-29357,sp-intranet-01.bank.local,9.8,2026-10-05,Open,High,No,Microsoft SharePoint privilege escalation\nCVE-2024-38063,ad-dc-01.bank.local,9.8,2026-11-10,Open,High,No,Windows TCP/IP IPv6 remote code execution\nCVE-2024-43451,ad-dc-01.bank.local,6.5,2026-11-25,Open,High,No,Windows NTLM hash disclosure spoofing\nCVE-2024-38077,ad-dc-02.bank.local,9.8,2026-11-14,Open,High,No,Windows Remote Desktop Licensing Service RCE\nCVE-2024-49039,ad-dc-02.bank.local,8.8,2026-12-01,Open,High,No,Windows Task Scheduler elevation of privilege\nCVE-2024-21412,ad-dc-02.bank.local,8.1,2026-09-18,Open,High,No,Windows SmartScreen security feature bypass\nCVE-2025-31324,erp-core-01.bank.local,10.0,2026-12-19,Open,High,No,SAP NetWeaver Visual Composer unrestricted file upload\nCVE-2024-20931,erp-core-01.bank.local,7.5,2026-10-28,Open,High,No,Oracle WebLogic Server JNDI injection\nCVE-2024-38816,core-api-01.bank.local,7.5,2026-11-04,Open,High,No,Spring Framework path traversal in WebMvc.fn\nCVE-2024-22243,core-api-01.bank.local,8.1,2026-10-15,Open,High,No,Spring Framework UriComponentsBuilder open redirect\nCVE-2023-34035,core-api-01.bank.local,5.3,2026-08-20,Open,High,No,Spring Security authorization rule misconfiguration\nCVE-2024-40711,bkp-veeam-01.bank.local,9.8,2026-12-08,Open,High,No,Veeam Backup & Replication unauthenticated RCE\nCVE-2024-50623,mft-cleo-01.bank.local,8.8,2026-12-14,Open,High,Yes,Cleo Harmony unrestricted file upload/download\nCVE-2024-10976,db-pg-01.bank.local,4.2,2026-09-10,Open,High,No,PostgreSQL row security policy bypass in PL/Perl\nCVE-2024-7348,db-pg-01.bank.local,8.8,2026-10-22,Open,High,No,PostgreSQL pg_dump time-of-check time-of-use race\nCVE-2024-2961,db-pg-01.bank.local,8.8,2026-11-02,Open,High,No,glibc iconv ISO-2022-CN-EXT out-of-bounds write\nCVE-2024-1086,db-pg-02.bank.local,7.8,2026-09-25,Open,High,No,Linux kernel netfilter nf_tables use-after-free\nCVE-2023-4911,db-pg-02.bank.local,7.8,2026-08-14,Open,High,No,glibc ld.so Looney Tunables local privilege escalation\nCVE-2024-2511,db-pg-02.bank.local,5.9,2026-10-01,Open,High,No,OpenSSL unbounded memory growth with TLSv1.3\nCVE-2024-23897,ci-jenkins-01.bank.local,9.8,2026-11-20,Open,Medium,No,Jenkins CLI arbitrary file read via args4j\nCVE-2024-27198,ci-jenkins-01.bank.local,9.8,2026-10-18,Risk Accepted,Medium,No,TeamCity legacy runner isolated in build VLAN\nCVE-2024-41110,k8s-node-01.bank.local,10.0,2026-11-29,Open,Medium,No,Docker Engine AuthZ plugin bypass\nCVE-2024-21626,k8s-node-01.bank.local,8.6,2026-10-08,Open,Medium,No,runc container breakout via leaked file descriptor\nCVE-2024-45337,k8s-node-01.bank.local,9.1,2026-12-03,Open,Medium,No,Go x/crypto SSH misuse of ServerConfig.PublicKeyCallback\nCVE-2024-24790,k8s-node-01.bank.local,9.8,2026-11-11,Open,Medium,No,Go net/netip IsPrivate classification mismatch\nCVE-2024-21733,app-tomcat-01.bank.local,5.3,2026-09-05,Open,Medium,No,Apache Tomcat HTTP request smuggling info leak\nCVE-2023-46589,app-tomcat-01.bank.local,7.5,2026-08-29,Open,Medium,No,Apache Tomcat HTTP trailer header request smuggling\nCVE-2022-42889,app-tomcat-01.bank.local,9.8,2026-07-15,Exception,Medium,No,Apache Commons Text mitigated by WAF and upgrade scheduled\nCVE-2022-3602,app-tomcat-01.bank.local,7.5,2026-09-12,Open,Medium,No,OpenSSL X.509 certificate Punycode buffer overrun\nCVE-2024-38200,wks-branch-04.bank.local,7.5,2026-11-01,Open,Low,No,Microsoft Office spoofing vulnerability\nCVE-2023-4863,wks-branch-04.bank.local,8.8,2026-10-10,Open,Low,No,libwebp heap buffer overflow in desktop image viewer\nCVE-2024-5535,wks-branch-04.bank.local,5.3,2026-09-01,Open,Low,No,OpenSSL SSL_select_next_proto buffer overread\nCVE-2024-4741,wks-branch-04.bank.local,5.9,2026-08-18,Open,Low,No,OpenSSL use-after-free in SSL_free_buffers\nCVE-2022-0778,wks-branch-04.bank.local,7.5,2026-07-22,Open,Low,No,OpenSSL BN_mod_sqrt infinite loop DoS";

type Criticality = "High" | "Medium" | "Low";
type Priority = "Act" | "Attend" | "Track*" | "Track";
type Exploitation = "Active" | "PoC" | "None";
type SlaState = "On Track" | "Overdue" | "Exception";

interface ParsedFinding {
  id: string;
  cve: string;
  host: string;
  cvss: number;
  severityLabel: string;
  firstDetected: string;
  status: string;
  isException: boolean;
  criticality: Criticality;
  internetFacing: boolean;
  title: string;
}

interface EnrichedFinding extends ParsedFinding {
  inKev: boolean;
  kevVendor: string;
  kevProduct: string;
  kevDateAdded: string;
  ransomware: boolean;
  epss: number | null;
  epssPercentile: number | null;
  exploitation: Exploitation;
  priority: Priority;
  riskScore: number;
  daysOpen: number;
  slaDays: number;
  dueDate: string;
  slaState: SlaState;
  daysOverdue: number;
}

interface ColumnMap {
  cve: string | null;
  host: string | null;
  cvss: string | null;
  severity: string | null;
  firstDetected: string | null;
  status: string | null;
  criticality: string | null;
  exposure: string | null;
  title: string | null;
}

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < len && text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      field += ch;
      i += 1;
    } else {
      if (ch === '"') {
        inQuotes = true;
        i += 1;
      } else if (ch === ",") {
        row.push(field.trim());
        field = "";
        i += 1;
      } else if (ch === "\r") {
        row.push(field.trim());
        field = "";
        if (row.some((cell) => cell.length > 0)) rows.push(row);
        row = [];
        if (i + 1 < len && text[i + 1] === "\n") i += 2;
        else i += 1;
      } else if (ch === "\n") {
        row.push(field.trim());
        field = "";
        if (row.some((cell) => cell.length > 0)) rows.push(row);
        row = [];
        i += 1;
      } else {
        field += ch;
        i += 1;
      }
    }
  }
  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) rows.push(row);
  return rows;
}

function normalizeHeader(h: string): string {
  return h.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function detectColumns(
  headers: string[],
  sampleRows: string[][] = []
): { map: ColumnMap; indices: Record<keyof ColumnMap, number> } {
  const norm = headers.map(normalizeHeader);
  // exact header first, then whole-word match ("public" must not hit "published"), then substring
  const findIdx = (patterns: string[], exclude: string[] = []): number => {
    const ok = (h: string) => !exclude.some((x) => h.includes(x));
    for (const p of patterns) {
      const exact = norm.findIndex((h) => h === p && ok(h));
      if (exact !== -1) return exact;
    }
    for (const p of patterns) {
      const word = norm.findIndex((h) => ` ${h} `.includes(` ${p} `) && ok(h));
      if (word !== -1) return word;
    }
    for (const p of patterns) {
      const partial = norm.findIndex((h) => h.includes(p) && ok(h));
      if (partial !== -1) return partial;
    }
    return -1;
  };

  // CVE column: pick the column whose values actually contain CVE IDs (Rapid7 "Vulnerability ID" is not a CVE)
  let cveIdx = -1;
  let bestHits = 0;
  headers.forEach((_, c) => {
    let hits = 0;
    for (const row of sampleRows) if (/CVE-\d{4}-\d{4,7}/i.test(row[c] ?? "")) hits += 1;
    if (hits > bestHits) {
      bestHits = hits;
      cveIdx = c;
    }
  });
  if (cveIdx === -1) cveIdx = findIdx(["cve", "cve id", "cve ids", "cveid", "cves"]);

  // CVSS: prefer a v3.x base score over v2, never temporal/environmental scores or vector strings
  const cvssCandidates = norm
    .map((h, i) => ({ h, i }))
    .filter(({ h }) => (h.includes("cvss") || h === "base score") && !/temporal|environmental|vector|version/.test(h));
  const cvssV3 = cvssCandidates.find(({ h }) => /cvss ?v?3|cvss3|v3 \d|v4|cvss4/.test(h));
  const cvssIdx = (cvssV3 ?? cvssCandidates[0])?.i ?? -1;

  const indices: Record<keyof ColumnMap, number> = {
    cve: cveIdx,
    host: findIdx(["host", "hostname", "dns", "dns name", "fqdn", "asset name", "asset names", "asset", "ip", "ip address", "asset ip address"], ["status", "id "]),
    cvss: cvssIdx,
    severity: findIdx(["severity", "risk", "vuln severity", "severity level", "risk factor", "threat"], ["score"]),
    firstDetected: findIdx(
      ["first detected", "first seen", "first found", "first observed", "date discovered", "discovered", "detected", "found date", "open date", "date"],
      ["publish", "last", "fixed", "modified", "updated", "due", "closed", "resolved"]
    ),
    status: findIdx(["vuln status", "finding status", "remediation status", "status", "state", "exception"], ["ip status", "host status"]),
    criticality: findIdx(["asset criticality", "criticality", "business criticality", "asset tier", "tier", "asset tags", "tags"]),
    exposure: findIdx(["internet facing", "exposure", "external", "public", "network zone", "zone", "dmz"]),
    title: findIdx(["title", "vulnerability title", "plugin name", "name", "vulnerability name", "vulnerability", "summary", "description"], ["asset", "host", "dns", "netbios"]),
  };

  const map: ColumnMap = {
    cve: indices.cve >= 0 ? headers[indices.cve] : null,
    host: indices.host >= 0 ? headers[indices.host] : null,
    cvss: indices.cvss >= 0 ? headers[indices.cvss] : null,
    severity: indices.severity >= 0 ? headers[indices.severity] : null,
    firstDetected: indices.firstDetected >= 0 ? headers[indices.firstDetected] : null,
    status: indices.status >= 0 ? headers[indices.status] : null,
    criticality: indices.criticality >= 0 ? headers[indices.criticality] : null,
    exposure: indices.exposure >= 0 ? headers[indices.exposure] : null,
    title: indices.title >= 0 ? headers[indices.title] : null,
  };

  return { map, indices };
}

const COLUMN_FIELDS: { key: keyof ColumnMap; label: string }[] = [
  { key: "cve", label: "CVE" },
  { key: "host", label: "Host" },
  { key: "cvss", label: "CVSS" },
  { key: "severity", label: "Severity" },
  { key: "firstDetected", label: "First Detected" },
  { key: "status", label: "Status" },
  { key: "criticality", label: "Asset Criticality" },
  { key: "exposure", label: "Exposure" },
  { key: "title", label: "Title" },
];

function parseCveId(raw: string): string {
  const m = raw.toUpperCase().match(/CVE-\d{4}-\d{4,7}/);
  return m ? m[0] : raw.trim().toUpperCase();
}

function parseCvss(rawCvss: string, rawSeverity: string): { cvss: number; label: string } {
  const n = Number.parseFloat(rawCvss);
  if (!Number.isNaN(n) && n >= 0 && n <= 10) {
    const label = n >= 9.0 ? "Critical" : n >= 7.0 ? "High" : n >= 4.0 ? "Medium" : "Low";
    return { cvss: Math.round(n * 10) / 10, label };
  }
  const s = rawSeverity.toLowerCase();
  if (s.includes("crit") || s === "5") return { cvss: 9.5, label: "Critical" };
  if (s.includes("high") || s === "4") return { cvss: 7.8, label: "High" };
  if (s.includes("med") || s === "3") return { cvss: 5.5, label: "Medium" };
  if (s.includes("low") || s === "2" || s === "1") return { cvss: 3.1, label: "Low" };
  return { cvss: 5.0, label: "Medium" };
}

function parseCriticality(raw: string): Criticality {
  const s = raw.toLowerCase();
  if (s.includes("high") || s.includes("crit") || s.includes("tier 1") || s.includes("tier-1") || s.includes("crown") || s.includes("pci")) {
    return "High";
  }
  if (s.includes("low") || s.includes("tier 3") || s.includes("tier-3") || s.includes("dev") || s.includes("workstation")) {
    return "Low";
  }
  return "Medium";
}

function parseExposure(raw: string, host: string): boolean {
  const s = raw.toLowerCase();
  if (s === "yes" || s === "true" || s === "1" || s.includes("ext") || s.includes("internet") || s.includes("public") || s.includes("dmz")) {
    return true;
  }
  if (s === "no" || s === "false" || s === "0" || s.includes("int") || s.includes("priv")) {
    return false;
  }
  const h = host.toLowerCase();
  return h.includes("dmz") || h.includes("ext") || h.includes("edge") || h.includes("vpn");
}

function parseDateIso(raw: string, fallback: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const isoMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (isoMatch) return `${isoMatch[1]}-${isoMatch[2]}-${isoMatch[3]}`;
  const usMatch = trimmed.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (usMatch) {
    const mm = usMatch[1].padStart(2, "0");
    const dd = usMatch[2].padStart(2, "0");
    return `${usMatch[3]}-${mm}-${dd}`;
  }
  const parsed = Date.parse(trimmed);
  if (!Number.isNaN(parsed)) {
    return new Date(parsed).toISOString().slice(0, 10);
  }
  return fallback;
}

function diffDays(startIso: string, endIso: string): number {
  const a = Date.parse(startIso + "T00:00:00Z");
  const b = Date.parse(endIso + "T00:00:00Z");
  if (Number.isNaN(a) || Number.isNaN(b)) return 0;
  return Math.max(0, Math.round((b - a) / 86_400_000));
}

function addDaysIso(startIso: string, days: number): string {
  const a = Date.parse(startIso + "T00:00:00Z");
  if (Number.isNaN(a)) return startIso;
  return new Date(a + days * 86_400_000).toISOString().slice(0, 10);
}

function isExceptionStatus(status: string): boolean {
  const s = status.toLowerCase();
  return s.includes("except") || s.includes("accept") || s.includes("waiv") || s.includes("defer") || s.includes("mitigat");
}

function priorityRank(p: Priority): number {
  if (p === "Act") return 4;
  if (p === "Attend") return 3;
  if (p === "Track*") return 2;
  return 1;
}

function priorityTone(p: Priority): "danger" | "warning" | undefined {
  if (p === "Act") return "danger";
  if (p === "Attend") return "warning";
  return undefined;
}

function slaTone(s: SlaState): "danger" | "success" | undefined {
  if (s === "Overdue") return "danger";
  if (s === "On Track") return "success";
  return undefined;
}

function clampNum(val: string, fallback: number, min: number, max: number): number {
  const n = Number.parseFloat(val);
  if (Number.isNaN(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export default function App() {
  const theme = useGrokTheme();

  // Dataset state
  const [csvText, setCsvText] = useState<string>(EXAMPLE_CSV);
  const [colOverrides, setColOverrides] = useState<Partial<Record<keyof ColumnMap, string>>>({});
  const [showMapping, setShowMapping] = useState<boolean>(false);
  const [isExampleData, setIsExampleData] = useState<boolean>(true);
  const [asOfDate, setAsOfDate] = useState<string>("2026-12-29");

  // Policy & scoring controls
  const [epssThresholdStr, setEpssThresholdStr] = useState<string>("0.25");
  const [weightHighStr, setWeightHighStr] = useState<string>("1.25");
  const [weightMedStr, setWeightMedStr] = useState<string>("1.00");
  const [weightLowStr, setWeightLowStr] = useState<string>("0.75");
  const [exposureMultStr, setExposureMultStr] = useState<string>("1.25");

  // Bank-style SLA defaults (days)
  const [slaKevExtStr, setSlaKevExtStr] = useState<string>("7");
  const [slaCritStr, setSlaCritStr] = useState<string>("15");
  const [slaHighStr, setSlaHighStr] = useState<string>("30");
  const [slaMedStr, setSlaMedStr] = useState<string>("90");
  const [slaLowStr, setSlaLowStr] = useState<string>("180");

  // Findings table view controls
  const [priorityFilter, setPriorityFilter] = useState<"All" | Priority>("All");
  const [hostFilter, setHostFilter] = useState<string>("ALL");
  const [sortBy, setSortBy] = useState<"risk" | "days" | "epss" | "cvss" | "due">("risk");
  const [overdueOnly, setOverdueOnly] = useState<boolean>(false);
  const [kevOnly, setKevOnly] = useState<boolean>(false);
  const [hideExceptions, setHideExceptions] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [tableView, setTableView] = useState<"Compact" | "Triage" | "Technical">("Triage");
  const [showAllRows, setShowAllRows] = useState<boolean>(false);

  // Executive summary audience
  const [summaryMode, setSummaryMode] = useState<"Executive" | "Operational">("Executive");

  const epssThreshold = clampNum(epssThresholdStr, 0.25, 0.01, 0.99);
  const wHigh = clampNum(weightHighStr, 1.25, 0.5, 2.5);
  const wMed = clampNum(weightMedStr, 1.0, 0.5, 2.5);
  const wLow = clampNum(weightLowStr, 0.75, 0.25, 2.0);
  const expMult = clampNum(exposureMultStr, 1.25, 1.0, 2.0);

  const slaKevExt = Math.round(clampNum(slaKevExtStr, 7, 1, 365));
  const slaCrit = Math.round(clampNum(slaCritStr, 15, 1, 365));
  const slaHigh = Math.round(clampNum(slaHighStr, 30, 1, 365));
  const slaMed = Math.round(clampNum(slaMedStr, 90, 1, 365));
  const slaLow = Math.round(clampNum(slaLowStr, 180, 1, 365));

  const parsed = useMemo(() => {
    const rawRows = parseCsvRows(csvText);
    if (rawRows.length < 2) {
      return {
        findings: [] as ParsedFinding[],
        colMap: null as ColumnMap | null,
        detectedMap: null as ColumnMap | null,
        headers: [] as string[],
        rawCount: 0,
        skippedCount: 0,
        splitRows: 0,
        extraFromSplit: 0,
        merged: 0,
      };
    }
    const headers = rawRows[0];
    const detected = detectColumns(headers, rawRows.slice(1, 201));
    const indices: Record<keyof ColumnMap, number> = { ...detected.indices };
    (Object.keys(indices) as (keyof ColumnMap)[]).forEach((k) => {
      const ov = colOverrides[k];
      if (!ov || ov === "__auto") return;
      if (ov === "__none") {
        indices[k] = -1;
        return;
      }
      const idx = headers.indexOf(ov);
      if (idx >= 0) indices[k] = idx;
    });
    const map = Object.fromEntries(
      (Object.keys(indices) as (keyof ColumnMap)[]).map((k) => [k, indices[k] >= 0 ? headers[indices[k]] : null])
    ) as unknown as ColumnMap;
    const findings: ParsedFinding[] = [];
    const byKey = new Map<string, ParsedFinding>();
    let skipped = 0;
    let splitRows = 0;
    let extraFromSplit = 0;
    let merged = 0;

    for (let r = 1; r < rawRows.length; r++) {
      const cells = rawRows[r];
      const rawCve = indices.cve >= 0 ? (cells[indices.cve] ?? "") : "";
      const rawHost = indices.host >= 0 ? (cells[indices.host] ?? "") : "";
      if (!rawCve && !rawHost) {
        skipped += 1;
        continue;
      }
      // Qualys/Rapid7 often pack several CVEs into one cell: split into one finding per CVE
      const cveMatches = Array.from(new Set(rawCve.toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) ?? []));
      const cveList = cveMatches.length > 0 ? cveMatches : [parseCveId(rawCve || `UNMAPPED-${r}`)];
      if (cveMatches.length > 1) {
        splitRows += 1;
        extraFromSplit += cveMatches.length - 1;
      }
      const host = rawHost || "unknown-host";
      const rawCvss = indices.cvss >= 0 ? (cells[indices.cvss] ?? "") : "";
      const rawSev = indices.severity >= 0 ? (cells[indices.severity] ?? "") : "";
      const { cvss, label } = parseCvss(rawCvss, rawSev);
      const rawDate = indices.firstDetected >= 0 ? (cells[indices.firstDetected] ?? "") : "";
      const firstDetected = parseDateIso(rawDate, asOfDate);
      const status = (indices.status >= 0 ? (cells[indices.status] ?? "") : "") || "Open";
      const isExc = isExceptionStatus(status);
      const rawCrit = indices.criticality >= 0 ? (cells[indices.criticality] ?? "") : "";
      const criticality = parseCriticality(rawCrit);
      const rawExp = indices.exposure >= 0 ? (cells[indices.exposure] ?? "") : "";
      const internetFacing = parseExposure(rawExp, host);
      const title = indices.title >= 0 ? (cells[indices.title] ?? "") : "";

      cveList.forEach((cve, k) => {
        // Nessus repeats a CVE per port/plugin: merge same CVE+host, keeping the oldest detection and worst CVSS
        const key = `${cve}|${host.toLowerCase()}`;
        const existing = byKey.get(key);
        if (existing) {
          merged += 1;
          if (firstDetected < existing.firstDetected) existing.firstDetected = firstDetected;
          if (cvss > existing.cvss) {
            existing.cvss = cvss;
            existing.severityLabel = label;
          }
          if (existing.isException && !isExc) {
            existing.isException = false;
            existing.status = status;
          }
          if (criticality === "High" || (criticality === "Medium" && existing.criticality === "Low")) existing.criticality = criticality;
          existing.internetFacing = existing.internetFacing || internetFacing;
          return;
        }
        const finding: ParsedFinding = {
          id: `${r}-${k}-${cve}-${host}`,
          cve,
          host,
          cvss,
          severityLabel: label,
          firstDetected,
          status,
          isException: isExc,
          criticality,
          internetFacing,
          title,
        };
        byKey.set(key, finding);
        findings.push(finding);
      });
    }

    return {
      findings,
      colMap: map,
      detectedMap: detected.map,
      headers: Array.from(new Set(headers.filter((h) => h.length > 0))),
      rawCount: rawRows.length - 1,
      skippedCount: skipped,
      splitRows,
      extraFromSplit,
      merged,
    };
  }, [csvText, asOfDate, colOverrides]);

  const enriched = useMemo<EnrichedFinding[]>(() => {
    const pocFloor = Math.max(0.05, epssThreshold * 0.4);
    return parsed.findings.map((f) => {
      const kev = KEV_SNAPSHOT[f.cve];
      const epssPair = EPSS_SNAPSHOT[f.cve];
      const inKev = Boolean(kev);
      const ransomware = Boolean(kev?.r);
      const epss = epssPair ? epssPair[0] : null;
      const epssPercentile = epssPair ? epssPair[1] : null;

      // SSVC-inspired exploitation state
      let exploitation: Exploitation = "None";
      if (inKev || (epss !== null && epss >= epssThreshold)) {
        exploitation = "Active";
      } else if ((epss !== null && epss >= pocFloor) || f.cvss >= 9.0) {
        exploitation = "PoC";
      }

      // SSVC-inspired decision matrix: Exploitation x Exposure x Asset Criticality
      let priority: Priority = "Track";
      if (exploitation === "Active") {
        if (f.internetFacing || f.criticality === "High") {
          priority = "Act";
        } else if (f.criticality === "Medium") {
          priority = "Attend";
        } else {
          priority = "Track*";
        }
      } else if (exploitation === "PoC") {
        if (f.internetFacing && f.criticality === "High") {
          priority = "Act";
        } else if (f.internetFacing || f.criticality === "High") {
          priority = "Attend";
        } else if (f.criticality === "Medium") {
          priority = "Track*";
        } else {
          priority = "Track";
        }
      } else {
        if (f.internetFacing && f.criticality === "High" && f.cvss >= 7.0) {
          priority = "Attend";
        } else if ((f.internetFacing || f.criticality === "High") && f.cvss >= 7.0) {
          priority = "Track*";
        } else {
          priority = "Track";
        }
      }

      // Transparent composite risk score (0-100)
      const baseCvssPts = (f.cvss / 10) * 40;
      const epssPts = (epss ?? 0) * 30;
      const kevPts = inKev ? (ransomware ? 30 : 22) : 0;
      const critWeight = f.criticality === "High" ? wHigh : f.criticality === "Medium" ? wMed : wLow;
      const expFactor = f.internetFacing ? expMult : 1.0;
      const rawScore = ((baseCvssPts + epssPts + kevPts) * critWeight * expFactor) / (wHigh * expMult);
      const riskScore = Math.min(100, Math.round(rawScore * 10) / 10);

      // SLA calculation
      let slaDays = slaLow;
      if (inKev && f.internetFacing) {
        slaDays = slaKevExt;
      } else if (priority === "Act" || f.cvss >= 9.0) {
        slaDays = slaCrit;
      } else if (priority === "Attend" || f.cvss >= 7.0) {
        slaDays = slaHigh;
      } else if (priority === "Track*" || f.cvss >= 4.0) {
        slaDays = slaMed;
      } else {
        slaDays = slaLow;
      }

      const daysOpen = diffDays(f.firstDetected, asOfDate);
      const dueDate = addDaysIso(f.firstDetected, slaDays);
      let slaState: SlaState = "On Track";
      let daysOverdue = 0;
      if (f.isException) {
        slaState = "Exception";
      } else if (daysOpen > slaDays) {
        slaState = "Overdue";
        daysOverdue = daysOpen - slaDays;
      }

      return {
        ...f,
        inKev,
        kevVendor: kev?.v ?? "",
        kevProduct: kev?.p ?? "",
        kevDateAdded: kev?.d ?? "",
        ransomware,
        epss,
        epssPercentile,
        exploitation,
        priority,
        riskScore,
        daysOpen,
        slaDays,
        dueDate,
        slaState,
        daysOverdue,
      };
    });
  }, [
    parsed.findings,
    epssThreshold,
    wHigh,
    wMed,
    wLow,
    expMult,
    slaKevExt,
    slaCrit,
    slaHigh,
    slaMed,
    slaLow,
    asOfDate,
  ]);

  const stats = useMemo(() => {
    const total = enriched.length;
    const activeOpen = enriched.filter((f) => !f.isException);
    const exceptions = enriched.filter((f) => f.isException);
    const overdue = activeOpen.filter((f) => f.slaState === "Overdue");
    const onTrack = activeOpen.filter((f) => f.slaState === "On Track");

    const byPriority: Record<Priority, number> = { Act: 0, Attend: 0, "Track*": 0, Track: 0 };
    for (const f of activeOpen) byPriority[f.priority] += 1;

    const kevAll = activeOpen.filter((f) => f.inKev);
    const kevRansom = kevAll.filter((f) => f.ransomware);
    const kevNonRansom = kevAll.filter((f) => !f.ransomware);
    const kevInternet = kevAll.filter((f) => f.internetFacing);
    const highEpssNonKev = activeOpen.filter((f) => !f.inKev && f.epss !== null && f.epss >= epssThreshold);
    const otherOpen = activeOpen.length - kevAll.length - highEpssNonKev.length;

    const aging = { b0: 0, b31: 0, b61: 0, b90: 0 };
    for (const f of activeOpen) {
      if (f.daysOpen <= 30) aging.b0 += 1;
      else if (f.daysOpen <= 60) aging.b31 += 1;
      else if (f.daysOpen <= 90) aging.b61 += 1;
      else aging.b90 += 1;
    }

    const hosts = Array.from(new Set(enriched.map((f) => f.host))).sort();
    const slaCompliancePct = activeOpen.length > 0 ? Math.round((onTrack.length / activeOpen.length) * 100) : 100;
    const meanRisk =
      activeOpen.length > 0
        ? Math.round((activeOpen.reduce((acc, f) => acc + f.riskScore, 0) / activeOpen.length) * 10) / 10
        : 0;
    const sortedDays = activeOpen.map((f) => f.daysOpen).sort((a, b) => a - b);
    const mid = Math.floor(sortedDays.length / 2);
    const medianDays =
      sortedDays.length === 0
        ? 0
        : sortedDays.length % 2 === 1
        ? sortedDays[mid]
        : Math.round((sortedDays[mid - 1] + sortedDays[mid]) / 2);

    const uniqueCves = new Set(enriched.map((f) => f.cve)).size;
    const matchedKevCves = new Set(enriched.filter((f) => f.inKev).map((f) => f.cve)).size;
    const matchedEpssCves = new Set(enriched.filter((f) => f.epss !== null).map((f) => f.cve)).size;

    return {
      total,
      activeOpenCount: activeOpen.length,
      exceptionCount: exceptions.length,
      overdueCount: overdue.length,
      onTrackCount: onTrack.length,
      byPriority,
      kevCount: kevAll.length,
      kevRansomCount: kevRansom.length,
      kevNonRansomCount: kevNonRansom.length,
      kevInternetCount: kevInternet.length,
      highEpssNonKevCount: highEpssNonKev.length,
      otherOpenCount: Math.max(0, otherOpen),
      aging,
      hosts,
      slaCompliancePct,
      meanRisk,
      medianDays,
      uniqueCves,
      matchedKevCves,
      matchedEpssCves,
    };
  }, [enriched, epssThreshold]);

  const missingEpssCves = useMemo(
    () => Array.from(new Set(enriched.filter((f) => f.epss === null && f.cve.startsWith("CVE-")).map((f) => f.cve))).sort(),
    [enriched]
  );

  const hostRollup = useMemo(() => {
    const map = new Map<
      string,
      {
        host: string;
        exposure: string;
        criticality: Criticality;
        openCount: number;
        exceptionCount: number;
        actCount: number;
        kevCount: number;
        overdueCount: number;
        maxRisk: number;
        riskBurden: number;
      }
    >();

    for (const f of enriched) {
      const existing = map.get(f.host);
      if (!existing) {
        map.set(f.host, {
          host: f.host,
          exposure: f.internetFacing ? "Internet" : "Internal",
          criticality: f.criticality,
          openCount: f.isException ? 0 : 1,
          exceptionCount: f.isException ? 1 : 0,
          actCount: !f.isException && f.priority === "Act" ? 1 : 0,
          kevCount: !f.isException && f.inKev ? 1 : 0,
          overdueCount: f.slaState === "Overdue" ? 1 : 0,
          maxRisk: f.isException ? 0 : f.riskScore,
          riskBurden: f.isException ? 0 : f.riskScore,
        });
      } else {
        if (f.internetFacing) existing.exposure = "Internet";
        if (f.criticality === "High" || (f.criticality === "Medium" && existing.criticality === "Low")) {
          existing.criticality = f.criticality;
        }
        if (f.isException) {
          existing.exceptionCount += 1;
        } else {
          existing.openCount += 1;
          if (f.priority === "Act") existing.actCount += 1;
          if (f.inKev) existing.kevCount += 1;
          if (f.slaState === "Overdue") existing.overdueCount += 1;
          if (f.riskScore > existing.maxRisk) existing.maxRisk = f.riskScore;
          existing.riskBurden = Math.round((existing.riskBurden + f.riskScore) * 10) / 10;
        }
      }
    }

    return Array.from(map.values()).sort(
      (a, b) => b.actCount - a.actCount || b.overdueCount - a.overdueCount || b.riskBurden - a.riskBurden
    );
  }, [enriched]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = enriched.filter((f) => {
      if (priorityFilter !== "All" && f.priority !== priorityFilter) return false;
      if (hostFilter !== "ALL" && f.host !== hostFilter) return false;
      if (overdueOnly && f.slaState !== "Overdue") return false;
      if (kevOnly && !f.inKev) return false;
      if (hideExceptions && f.isException) return false;
      if (q) {
        const hay = `${f.cve} ${f.host} ${f.kevVendor} ${f.kevProduct} ${f.title}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sorted = [...list].sort((a, b) => {
      if (sortBy === "risk") return b.riskScore - a.riskScore || priorityRank(b.priority) - priorityRank(a.priority);
      if (sortBy === "days") return b.daysOpen - a.daysOpen;
      if (sortBy === "epss") return (b.epss ?? -1) - (a.epss ?? -1);
      if (sortBy === "cvss") return b.cvss - a.cvss;
      return a.dueDate.localeCompare(b.dueDate);
    });
    return sorted;
  }, [enriched, priorityFilter, hostFilter, overdueOnly, kevOnly, hideExceptions, searchQuery, sortBy]);

  const priorityCounts = useMemo(() => {
    const counts: Record<"All" | Priority, number> = { All: 0, Act: 0, Attend: 0, "Track*": 0, Track: 0 };
    for (const f of enriched) {
      if (hideExceptions && f.isException) continue;
      counts.All += 1;
      counts[f.priority] += 1;
    }
    return counts;
  }, [enriched, hideExceptions]);

  const execSummary = useMemo(() => {
    const datasetTag = isExampleData ? "[EXAMPLE DATASET — REPLACE WITH SCANNER EXPORT]" : "[SCANNER EXPORT TRIAGE]";
    const topHosts = hostRollup
      .filter((h) => h.openCount > 0)
      .slice(0, 3)
      .map((h) => `${h.host} (${h.actCount} Act, ${h.overdueCount} overdue)`)
      .join("; ");

    const openList = enriched.filter((f) => !f.isException);
    const overdueKev = openList.filter((f) => f.inKev && f.slaState === "Overdue");
    const actOverdue = openList.filter((f) => f.priority === "Act" && f.slaState === "Overdue");
    const kevExceptions = enriched.filter((f) => f.isException && f.inKev);
    const worstOverdue = [...openList].sort((a, b) => b.daysOverdue - a.daysOverdue)[0];
    const hostsOf = (list: EnrichedFinding[]) => Array.from(new Set(list.map((f) => f.host))).slice(0, 4).join(", ");

    const bottomLine =
      stats.byPriority.Act === 0 && stats.overdueCount === 0
        ? `Bottom Line: No Act-priority findings and no SLA breaches; the backlog is within policy remediation timelines.`
        : `Bottom Line: ${stats.byPriority.Act} findings require immediate action (Act), ${actOverdue.length} of them already past SLA. ${overdueKev.length > 0 ? `${overdueKev.length} known-exploited (CISA KEV) findings are overdue on ${hostsOf(overdueKev)}.` : "No CISA KEV findings are overdue."}${worstOverdue && worstOverdue.daysOverdue > 0 ? ` Oldest breach: ${worstOverdue.cve} on ${worstOverdue.host}, ${worstOverdue.daysOverdue} days past due.` : ""}`;

    const decisions: string[] = [];
    if (overdueKev.length > 0) {
      decisions.push(`- Approve an emergency change window for ${overdueKev.length} overdue KEV findings (${hostsOf(overdueKev)}), or require documented compensating controls until patched.`);
    }
    if (kevExceptions.length > 0) {
      decisions.push(`- Re-review ${kevExceptions.length} risk acceptances that cover known-exploited (KEV) vulnerabilities; confirm compensating controls, an expiry date and senior risk-owner sign-off.`);
    }
    if (stats.aging.b90 > 0) {
      decisions.push(`- Confirm accountable owners and target dates for ${stats.aging.b90} findings open more than 90 days.`);
    }
    if (decisions.length === 0) decisions.push("- None this period; continue standard remediation cadence.");

    const dataBasis = `Data Basis: CISA KEV catalog ${KEV_META.catalogVersion} and FIRST EPSS ${EPSS_META.snapshotDate} snapshots${missingEpssCves.length > 0 ? `; ${missingEpssCves.length} CVEs had no EPSS score and were prioritized on KEV status, CVSS, exposure and asset criticality` : ""}.`;

    if (summaryMode === "Executive") {
      return [
        `${datasetTag}`,
        `Vulnerability Management Program Status — As of ${asOfDate}`,
        "",
        bottomLine,
        "",
        `Decisions Requested:`,
        ...decisions,
        "",
        `Risk Posture: Across ${stats.hosts.length} in-scope assets, ${stats.activeOpenCount} active vulnerabilities remain open (mean composite risk ${stats.meanRisk}/100; median age ${stats.medianDays} days). Under the SSVC prioritization model (EPSS threshold ${Math.round(epssThreshold * 100)}%), ${stats.byPriority.Act} findings require immediate remediation (Act) and ${stats.byPriority.Attend} require scheduled near-term action (Attend). Known exploitation exposure stands at ${stats.kevCount} open CISA KEV findings—including ${stats.kevInternetCount} internet-facing and ${stats.kevRansomCount} linked to known ransomware campaigns.`,
        "",
        `SLA Adherence & Aging: Overall remediation SLA compliance is ${stats.slaCompliancePct}% (${stats.onTrackCount} on track, ${stats.overdueCount} overdue against policy thresholds of ${slaKevExt}d KEV internet-facing / ${slaCrit}d Critical / ${slaHigh}d High / ${slaMed}d Medium / ${slaLow}d Low). Aging backlog consists of ${stats.aging.b0} findings at 0–30 days, ${stats.aging.b31} at 31–60 days, ${stats.aging.b61} at 61–90 days, and ${stats.aging.b90} exceeding 90 days.`,
        "",
        `Exceptions & Focus Areas: ${stats.exceptionCount} findings are currently tracked under documented risk acceptance or formal exception status and excluded from active SLA compliance. Highest remediation concentration sits on ${topHosts || "no active hosts"}.`,
        "",
        `Key Program Metrics (CISM Alignment):`,
        `- Active Open Findings: ${stats.activeOpenCount} (${stats.byPriority.Act} Act / ${stats.byPriority.Attend} Attend / ${stats.byPriority["Track*"]} Track* / ${stats.byPriority.Track} Track)`,
        `- SLA Adherence Rate: ${stats.slaCompliancePct}% (${stats.overdueCount} overdue)`,
        `- CISA KEV Exposure: ${stats.kevCount} open (${stats.kevInternetCount} internet-facing, ${stats.kevRansomCount} ransomware-linked)`,
        `- Risk-Accepted Exceptions: ${stats.exceptionCount}${kevExceptions.length > 0 ? ` (${kevExceptions.length} on KEV)` : ""}`,
        "",
        dataBasis,
      ].join("\n");
    }

    const immediateList = enriched
      .filter((f) => !f.isException && (f.priority === "Act" || f.slaState === "Overdue"))
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 6)
      .map(
        (f) =>
          `- ${f.host} | ${f.cve} | ${f.priority} (Risk ${f.riskScore}) | ${f.inKev ? (f.ransomware ? "KEV+Ransomware" : "KEV") : f.epss !== null ? `EPSS ${Math.round(f.epss * 100)}%` : "No EPSS"} | ${f.slaState === "Overdue" ? `Overdue by ${f.daysOverdue}d` : `Due ${f.dueDate}`}`
      );

    return [
      `${datasetTag}`,
      `Operational Patch Triage Queue — As of ${asOfDate}`,
      "",
      `Summary: ${stats.activeOpenCount} open findings across ${stats.hosts.length} hosts. ${stats.byPriority.Act} Act-priority items and ${stats.overdueCount} SLA breaches require immediate change-window scheduling. ${stats.kevInternetCount} internet-facing KEV findings carry a ${slaKevExt}-day emergency remediation SLA.`,
      "",
      `Top Immediate Remediation Targets:`,
      ...(immediateList.length > 0 ? immediateList : ["- None"]),
      "",
      `Priority Hosts for Next Maintenance Window: ${topHosts || "None"}`,
      "",
      dataBasis,
    ].join("\n");
  }, [
    isExampleData,
    hostRollup,
    summaryMode,
    asOfDate,
    stats,
    epssThreshold,
    slaKevExt,
    slaCrit,
    slaHigh,
    slaMed,
    slaLow,
    enriched,
    missingEpssCves,
  ]);

  const resetPolicy = () => {
    setEpssThresholdStr("0.25");
    setWeightHighStr("1.25");
    setWeightMedStr("1.00");
    setWeightLowStr("0.75");
    setExposureMultStr("1.25");
    setSlaKevExtStr("7");
    setSlaCritStr("15");
    setSlaHighStr("30");
    setSlaMedStr("90");
    setSlaLowStr("180");
  };

  const handleLoadExample = () => {
    setCsvText(EXAMPLE_CSV);
    setIsExampleData(true);
    setColOverrides({});
    setPriorityFilter("All");
    setHostFilter("ALL");
    setOverdueOnly(false);
    setKevOnly(false);
    setHideExceptions(false);
    setSearchQuery("");
  };

  const handleClearCsv = () => {
    setCsvText("");
    setIsExampleData(false);
    setColOverrides({});
  };

  const handleFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((text) => {
      setCsvText(text);
      setIsExampleData(false);
      setColOverrides({});
    });
  };

  const handleTextareaChange = (e: ChangeEvent<HTMLTextAreaElement>) => {
    setCsvText(e.target.value);
    setIsExampleData(false);
  };

  const rowWrapStyle: CSSProperties = {
    display: "flex",
    flexWrap: "wrap",
    gap: 10,
    alignItems: "flex-end",
  };

  const textareaStyle: CSSProperties = {
    width: "100%",
    minHeight: 132,
    boxSizing: "border-box",
    padding: 12,
    borderRadius: theme.radius.md,
    border: `1px solid ${theme.border.default}`,
    backgroundColor: theme.bg.subtle,
    color: theme.text.primary,
    fontFamily: theme.font.mono,
    fontSize: theme.font.code.fontSize,
    lineHeight: theme.font.code.lineHeight,
    resize: "vertical",
  };

  const visibleFindings = showAllRows ? filteredFindings : filteredFindings.slice(0, 25);

  const findingColumns =
    tableView === "Compact"
      ? ["Finding", "Priority · Risk", "SLA"]
      : tableView === "Triage"
      ? ["CVE", "Host", "Priority", "Risk", "KEV / EPSS", "SLA", "Age"]
      : ["CVE", "Host", "Vendor / Product", "CVSS", "Exposure", "Criticality", "Detected / Due"];

  const findingRows = visibleFindings.map((f) => {
    if (tableView === "Compact") {
      const slaShort =
        f.slaState === "Overdue"
          ? { text: `Overdue ${f.daysOverdue}d`, tone: "danger" as const }
          : f.slaState === "Exception"
          ? "Exception"
          : { text: `${f.slaDays - f.daysOpen}d left`, tone: "success" as const };
      return [
        `${f.cve} · ${f.host}${f.inKev ? (f.ransomware ? " · KEV+Ransomware" : " · KEV") : ""}`,
        { text: `${f.priority} · ${f.riskScore.toFixed(0)}`, tone: priorityTone(f.priority) },
        slaShort,
      ];
    }
    if (tableView === "Triage") {
      const intelLabel = f.inKev
        ? f.ransomware
          ? `KEV (Ransomware) · ${f.epss !== null ? `${Math.round(f.epss * 100)}%` : "—"}`
          : `KEV · ${f.epss !== null ? `${Math.round(f.epss * 100)}%` : "—"}`
        : f.epss !== null
        ? `EPSS ${(f.epss * 100).toFixed(1)}%`
        : `EPSS n/a · CVSS ${f.cvss.toFixed(1)}`;

      const slaLabel =
        f.slaState === "Overdue"
          ? `Overdue (${f.daysOverdue}d)`
          : f.slaState === "Exception"
          ? f.status
          : `On Track (${f.slaDays - f.daysOpen}d left)`;

      return [
        f.cve,
        f.host,
        { text: f.priority, tone: priorityTone(f.priority) },
        f.riskScore.toFixed(1),
        f.inKev ? { text: intelLabel, tone: "danger" as const } : intelLabel,
        { text: slaLabel, tone: slaTone(f.slaState) },
        `${f.daysOpen}d`,
      ];
    }

    const productText = f.kevVendor
      ? `${f.kevVendor} ${f.kevProduct}`
      : f.title
      ? f.title.slice(0, 44)
      : "—";

    return [
      f.cve,
      f.host,
      productText,
      `${f.cvss.toFixed(1)} (${f.severityLabel})`,
      f.internetFacing ? { text: "Internet", tone: "warning" as const } : "Internal",
      f.criticality,
      `${f.firstDetected} → ${f.dueDate}`,
    ];
  });

  const hostRows = hostRollup.map((h) => [
    h.host,
    h.exposure === "Internet" ? { text: "Internet", tone: "warning" as const } : "Internal",
    h.criticality,
    String(h.openCount),
    h.actCount > 0 ? { text: `${h.actCount} Act / ${h.kevCount} KEV`, tone: "danger" as const } : `0 Act / ${h.kevCount} KEV`,
    h.overdueCount > 0 ? { text: String(h.overdueCount), tone: "danger" as const } : "0",
    h.maxRisk.toFixed(1),
  ]);

  const topHostBars = hostRollup
    .filter((h) => h.riskBurden > 0)
    .slice(0, 8)
    .map((h) => ({
      label: h.host.replace(/\.bank\.local$/, ""),
      value: h.riskBurden,
      display: `${h.riskBurden.toFixed(0)} pts`,
      meta: `${h.openCount} open · ${h.actCount} Act · ${h.overdueCount} overdue`,
    }));

  return (
    <Page
      title="Vuln Triage Workbench"
      summary="Client-side vulnerability prioritization, CISA KEV and EPSS enrichment, SLA tracking, and executive reporting for scanner CSV exports. All processing runs locally in the browser; no finding data leaves your device."
      width="wide"
    >
      <TableOfContents
        items={[
          { label: "Data Input & Column Mapping", id: "input" },
          { label: "Risk Posture & Charts", id: "posture" },
          { label: "Prioritization Model & SLA Policy", id: "policy" },
          { label: "Findings Queue", id: "findings" },
          { label: "Host Risk Rollup", id: "hosts" },
          { label: "Executive Summary Generator", id: "executive" },
          { label: "Method & Sources", id: "method" },
        ]}
      />

      <Section
        heading="Data Input & Column Mapping"
        id="input"
        caption="Upload or paste a Qualys, Tenable/Nessus, or Rapid7 CSV export, or explore with the built-in bank example dataset. Columns are auto-detected and can be remapped."
      >
        <Callout lead="Local browser processing" tone="info">
          {isExampleData
            ? `Showing the built-in example dataset (50 synthetic bank findings across 21 hosts using real CVEs). Upload or paste your own CSV export below to replace it; it is processed only in your browser and never transmitted or stored.`
            : `Analyzing pasted CSV data locally in your browser (${parsed.findings.length} findings from ${parsed.rawCount} rows). Nothing is transmitted off-device.`}
        </Callout>

        <div style={rowWrapStyle}>
          <Button label="Load example data" onClick={handleLoadExample} variant="primary" icon="refresh" />
          <Button label="Clear CSV" onClick={handleClearCsv} variant="quiet" />
          <Input
            label="As-of date (YYYY-MM-DD)"
            value={asOfDate}
            onChange={setAsOfDate}
            placeholder="2026-12-29"
          />
        </div>

        <div style={rowWrapStyle}>
          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: theme.text.secondary }}>
            Upload scanner CSV (stays on this device)
            <input type="file" accept=".csv,text/csv,text/plain" onChange={handleFileUpload} aria-label="Upload scanner CSV" />
          </label>
        </div>

        {!/^\d{4}-\d{2}-\d{2}$/.test(asOfDate) && (
          <Callout lead="As-of date not recognized" tone="warning">
            Enter the as-of date as YYYY-MM-DD; ages, due dates and SLA breaches are unreliable until it is fixed.
          </Callout>
        )}

        <textarea
          style={textareaStyle}
          value={csvText}
          onChange={handleTextareaChange}
          placeholder="CVE,Host,CVSS,First Detected,Status,Asset Criticality,Internet Facing,Title"
          aria-label="Scanner CSV input"
        />

        {parsed.colMap && (
          <Properties
            items={[
              {
                label: "Parsed findings",
                value: `${parsed.findings.length} findings from ${parsed.rawCount} rows across ${stats.hosts.length} hosts (${stats.uniqueCves} unique CVEs; ${stats.matchedKevCves} KEV, ${stats.matchedEpssCves} EPSS matched)`,
              },
              {
                label: "Row handling",
                value: `${parsed.splitRows} multi-CVE rows split into +${parsed.extraFromSplit} findings · ${parsed.merged} duplicate CVE+host rows merged (oldest detection, worst CVSS kept) · ${parsed.skippedCount} blank rows skipped`,
              },
              {
                label: "Column mapping",
                value: COLUMN_FIELDS.map((c) => `${c.label}: ${parsed.colMap ? parsed.colMap[c.key] ?? "none" : "none"}${colOverrides[c.key] && colOverrides[c.key] !== "__auto" ? " (manual)" : ""}`).join(" · "),
              },
            ]}
          />
        )}

        {parsed.colMap && !parsed.colMap.cve && (
          <Callout lead="No CVE column detected" tone="warning">
            Findings cannot be matched to CISA KEV or EPSS without a CVE column. Turn on "Adjust column mapping" below and pick the column that holds CVE IDs.
          </Callout>
        )}

        {parsed.headers.length > 0 && (
          <Toggle label="Adjust column mapping" value={showMapping} onChange={setShowMapping} />
        )}

        {showMapping && parsed.headers.length > 0 && (
          <>
            <div style={rowWrapStyle}>
              {COLUMN_FIELDS.map((c) => (
                <Select
                  key={c.key}
                  label={c.label}
                  value={colOverrides[c.key] ?? "__auto"}
                  onChange={(v: string) => setColOverrides((prev) => ({ ...prev, [c.key]: v }))}
                  options={[
                    { value: "__auto", label: `Auto: ${parsed.detectedMap?.[c.key] ?? "none"}` },
                    { value: "__none", label: "Not mapped" },
                    ...parsed.headers.map((h) => ({ value: h, label: h })),
                  ]}
                />
              ))}
            </div>
            <div style={rowWrapStyle}>
              <Button label="Reset to auto-detect" onClick={() => setColOverrides({})} variant="quiet" />
            </div>
          </>
        )}

        {missingEpssCves.length > 0 && (
          <Callout lead={`${missingEpssCves.length} CVEs have no EPSS score in the embedded snapshot`} tone="warning">
            {`These are not treated as "safe". They are triaged on CISA KEV status, CVSS (9.0+ is treated as likely-exploitable PoC), internet exposure and asset criticality, show as "EPSS n/a" in the queue, and add 0 EPSS points to the composite score, so check them by hand or pull live scores from FIRST: https://api.first.org/data/v1/epss?cve=${missingEpssCves.slice(0, 100).join(",")}`}
          </Callout>
        )}
      </Section>

      {enriched.length > 0 && (
        <Section heading="Risk Posture & Charts" id="posture">
          <Text>
            {isExampleData
              ? `Example bank backlog as of ${asOfDate}: ${stats.byPriority.Act} Act-priority findings and ${stats.overdueCount} SLA breaches across ${stats.hosts.length} hosts.`
              : `Current backlog as of ${asOfDate}: ${stats.byPriority.Act} Act-priority findings and ${stats.overdueCount} SLA breaches across ${stats.hosts.length} hosts.`}
          </Text>

          <Metrics
            metrics={[
              {
                value: stats.activeOpenCount,
                label: "Active Open Findings",
                detail: `${stats.exceptionCount} in exception`,
              },
              {
                value: stats.byPriority.Act,
                label: "SSVC Act Priority",
                detail: `${stats.byPriority.Attend} Attend`,
                tone: stats.byPriority.Act > 0 ? "danger" : "success",
              },
              {
                value: stats.overdueCount,
                label: "Overdue SLA",
                detail: `${stats.slaCompliancePct}% SLA adherence`,
                tone: stats.overdueCount > 0 ? "danger" : "success",
              },
              {
                value: stats.kevCount,
                label: "Open CISA KEV",
                detail: `${stats.kevInternetCount} internet · ${stats.kevRansomCount} ransomware`,
                tone: stats.kevCount > 0 ? "warning" : "success",
              },
              {
                value: `${stats.slaCompliancePct}%`,
                label: "SLA Compliance",
                detail: `${stats.onTrackCount} of ${stats.activeOpenCount} on track`,
                tone: stats.slaCompliancePct >= 85 ? "success" : stats.slaCompliancePct >= 65 ? "warning" : "danger",
              },
              {
                value: stats.meanRisk.toFixed(1),
                label: "Mean Risk Score",
                detail: "0–100 composite scale",
              },
              {
                value: `${stats.medianDays}d`,
                label: "Median Days Open",
                detail: `${stats.aging.b90} findings over 90d`,
              },
              {
                value: stats.hosts.length,
                label: "Impacted Hosts",
                detail: `${stats.uniqueCves} unique CVEs`,
              },
            ]}
          />

          <Grid columns={2}>
            <Section heading="Backlog by SSVC Priority" caption="Active open findings excluding formal exceptions.">
              <Bars
                emphasis={0}
                bars={[
                  { label: "Act", value: stats.byPriority.Act, display: String(stats.byPriority.Act), meta: "Immediate remediation" },
                  { label: "Attend", value: stats.byPriority.Attend, display: String(stats.byPriority.Attend), meta: "Next patch cycle" },
                  { label: "Track*", value: stats.byPriority["Track*"], display: String(stats.byPriority["Track*"]), meta: "Monitor closely" },
                  { label: "Track", value: stats.byPriority.Track, display: String(stats.byPriority.Track), meta: "Standard lifecycle" },
                ]}
              />
            </Section>

            <Section heading="SLA Compliance Breakdown" caption="All parsed findings including documented exceptions.">
              <Pie
                total={true}
                label="findings"
                parts={[
                  { label: "On Track", value: stats.onTrackCount, display: `${stats.onTrackCount} findings` },
                  { label: "Overdue", value: stats.overdueCount, display: `${stats.overdueCount} findings` },
                  { label: "Exception", value: stats.exceptionCount, display: `${stats.exceptionCount} findings` },
                ]}
              />
            </Section>

            <Section heading="Aging Buckets (Days Open)" caption="Active open findings grouped by days since first detection.">
              <Columns
                emphasis={3}
                points={[
                  { label: "0–30d", value: stats.aging.b0, display: String(stats.aging.b0) },
                  { label: "31–60d", value: stats.aging.b31, display: String(stats.aging.b31) },
                  { label: "61–90d", value: stats.aging.b61, display: String(stats.aging.b61) },
                  { label: "90+d", value: stats.aging.b90, display: String(stats.aging.b90) },
                ]}
              />
            </Section>

            <Section heading="Exploitation & KEV Exposure" caption={`EPSS active threshold set to ${Math.round(epssThreshold * 100)}%.`}>
              <Bars
                emphasis={0}
                bars={[
                  { label: "KEV + Ransomware", value: stats.kevRansomCount, display: String(stats.kevRansomCount), meta: "Confirmed ransomware campaign" },
                  { label: "KEV (Other)", value: stats.kevNonRansomCount, display: String(stats.kevNonRansomCount), meta: "Active exploitation catalog" },
                  { label: "High EPSS (Non-KEV)", value: stats.highEpssNonKevCount, display: String(stats.highEpssNonKevCount), meta: `EPSS ≥ ${Math.round(epssThreshold * 100)}%` },
                  { label: "Other Open", value: stats.otherOpenCount, display: String(stats.otherOpenCount), meta: "Below threshold / unmapped" },
                ]}
              />
            </Section>
          </Grid>
        </Section>
      )}

      <Section
        heading="Prioritization Model & SLA Policy"
        id="policy"
        caption="Adjust EPSS threshold, asset multipliers, and bank SLA windows. All metrics, charts, and queues recalculate immediately."
        actions={<Button label="Reset defaults" onClick={resetPolicy} variant="quiet" icon="refresh" />}
      >
        <div style={rowWrapStyle}>
          <Select
            label="EPSS Active Threshold"
            value={epssThresholdStr}
            onChange={setEpssThresholdStr}
            options={[
              { value: "0.10", label: "10% (0.10) — Conservative" },
              { value: "0.25", label: "25% (0.25) — Balanced" },
              { value: "0.50", label: "50% (0.50) — Focused" },
              { value: "0.70", label: "70% (0.70) — High-confidence" },
            ]}
          />
          <Input label="High Crit Weight" value={weightHighStr} onChange={setWeightHighStr} type="number" />
          <Input label="Med Crit Weight" value={weightMedStr} onChange={setWeightMedStr} type="number" />
          <Input label="Low Crit Weight" value={weightLowStr} onChange={setWeightLowStr} type="number" />
          <Input label="Internet Multiplier" value={exposureMultStr} onChange={setExposureMultStr} type="number" />
        </div>

        <div style={rowWrapStyle}>
          <Input label="KEV Internet SLA (d)" value={slaKevExtStr} onChange={setSlaKevExtStr} type="number" />
          <Input label="Critical / Act SLA (d)" value={slaCritStr} onChange={setSlaCritStr} type="number" />
          <Input label="High / Attend SLA (d)" value={slaHighStr} onChange={setSlaHighStr} type="number" />
          <Input label="Medium / Track* SLA (d)" value={slaMedStr} onChange={setSlaMedStr} type="number" />
          <Input label="Low / Track SLA (d)" value={slaLowStr} onChange={setSlaLowStr} type="number" />
        </div>

        <Equation>
          Risk = min{" "}
          <Paren>
            100,{" "}
            <Frac
              num="(40 · CVSS / 10 + 30 · EPSS + KEV_pts) · W_crit · W_exp"
              den="W_high · W_internet"
            />
          </Paren>
        </Equation>
        <Text>
          KEV_pts equals 30 when CISA KEV flags known ransomware use, 22 for other KEV entries, and 0 otherwise. SSVC priority combines Exploitation (Active from KEV or EPSS ≥ threshold, PoC from elevated EPSS or CVSS ≥ 9.0, else None), Exposure (Internet vs Internal), and Asset Criticality (High, Medium, Low).
        </Text>
      </Section>

      {enriched.length > 0 && (
        <Section
          heading="Findings Queue"
          id="findings"
          caption={`Showing ${visibleFindings.length} of ${filteredFindings.length} matching findings.`}
        >
          <div style={rowWrapStyle}>
            <Segmented
              value={priorityFilter}
              onChange={(v: "All" | Priority) => setPriorityFilter(v)}
              options={[
                { value: "All", label: "All", count: priorityCounts.All },
                { value: "Act", label: "Act", count: priorityCounts.Act },
                { value: "Attend", label: "Attend", count: priorityCounts.Attend },
                { value: "Track*", label: "Track*", count: priorityCounts["Track*"] },
                { value: "Track", label: "Track", count: priorityCounts.Track },
              ]}
            />
            <Segmented
              value={tableView}
              onChange={(v: "Compact" | "Triage" | "Technical") => setTableView(v)}
              options={[
                { value: "Compact", label: "Compact (phone)" },
                { value: "Triage", label: "Triage Columns" },
                { value: "Technical", label: "Technical Columns" },
              ]}
            />
          </div>

          <div style={rowWrapStyle}>
            <Select
              label="Host"
              value={hostFilter}
              onChange={setHostFilter}
              options={[
                { value: "ALL", label: `All hosts (${stats.hosts.length})` },
                ...stats.hosts.map((h) => ({ value: h, label: h })),
              ]}
            />
            <Select
              label="Sort by"
              value={sortBy}
              onChange={(v: "risk" | "days" | "epss" | "cvss" | "due") => setSortBy(v)}
              options={[
                { value: "risk", label: "Composite Risk (High–Low)" },
                { value: "days", label: "Days Open (Oldest)" },
                { value: "epss", label: "EPSS (High–Low)" },
                { value: "cvss", label: "CVSS (High–Low)" },
                { value: "due", label: "Due Date (Earliest)" },
              ]}
            />
            <Input
              label="Search"
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder="CVE, host, vendor, title..."
            />
            <Toggle label="Overdue only" value={overdueOnly} onChange={setOverdueOnly} />
            <Toggle label="KEV only" value={kevOnly} onChange={setKevOnly} />
            <Toggle label="Hide exceptions" value={hideExceptions} onChange={setHideExceptions} />
          </div>

          {findingRows.length > 0 && (
            <Table
              columns={findingColumns}
              rows={findingRows}
              align={
                tableView === "Compact"
                  ? ["start", "start", "end"]
                  : ["start", "start", "start", "end", "start", "start", "end"]
              }
            />
          )}

          {filteredFindings.length > 25 && (
            <div style={rowWrapStyle}>
              <Button
                label={showAllRows ? "Show top 25" : `Show all ${filteredFindings.length} rows`}
                onClick={() => setShowAllRows((prev) => !prev)}
                variant="quiet"
              />
            </div>
          )}
        </Section>
      )}

      {hostRollup.length > 0 && (
        <Section
          heading="Host Risk Rollup"
          id="hosts"
          caption="Per-asset aggregation ranked by Act-priority count, SLA breaches, and cumulative open risk burden."
        >
          {topHostBars.length > 0 && (
            <Bars bars={topHostBars} emphasis={0} />
          )}
          <Table
            columns={["Host", "Exposure", "Criticality", "Open", "Act / KEV", "Overdue", "Max Risk"]}
            rows={hostRows}
            align={["start", "start", "start", "end", "start", "end", "end"]}
          />
        </Section>
      )}

      {enriched.length > 0 && (
        <Section
          heading="Executive Summary Generator"
          id="executive"
          caption="Ready-to-paste leadership status brief framed in ISACA CISM program-metrics terms. Use the Copy button in the top-right corner of the block."
        >
          <Segmented
            value={summaryMode}
            onChange={(v: "Executive" | "Operational") => setSummaryMode(v)}
            options={[
              { value: "Executive", label: "Executive Brief (Leadership / Risk Committee)" },
              { value: "Operational", label: "Operational Queue (IT / Patch Owners)" },
            ]}
          />
          <CodeBlock maxHeight={380}>{execSummary}</CodeBlock>
        </Section>
      )}

      <Section heading="Method & Sources" id="method">
        <Properties
          items={[
            {
              label: "CISA KEV Snapshot",
              value: `Catalog ${KEV_META.catalogVersion} (released ${KEV_META.dateReleasedPt}); ${KEV_META.embeddedCount} curated and newest entries embedded inline out of ${KEV_META.totalCatalogCount} catalog records`,
            },
            {
              label: "FIRST EPSS Snapshot",
              value: `Snapshot date ${EPSS_META.snapshotDate}; ${EPSS_META.embeddedCount} CVEs embedded inline with probability and percentile`,
            },
            {
              label: "SSVC Decision Logic",
              value: "Exploitation (Active via KEV or EPSS ≥ threshold, PoC via elevated EPSS or CVSS ≥ 9.0, else None) × Exposure (Internet vs Internal) × Asset Criticality (High / Medium / Low) → Act, Attend, Track*, Track",
            },
            {
              label: "SLA Precedence",
              value: "Documented Risk Accepted / Exception statuses are excluded from SLA breach counts; KEV + Internet-facing findings enforce the emergency SLA override; all other open findings inherit the strictest matching priority or CVSS SLA",
            },
            {
              label: "CSV Row Handling",
              value: "Auto-detection reads each column's values to find CVE IDs, prefers CVSS v3.x base scores over v2 (ignoring temporal scores and vectors), and never uses publish or last-seen dates as first detection. A cell with several CVEs becomes one finding per CVE. Repeated CVE + host rows (per port or plugin) are merged, keeping the oldest detection date and the worst CVSS. Any detected column can be overridden manually.",
            },
            {
              label: "Missing EPSS",
              value: "CVEs outside the embedded EPSS snapshot show as EPSS n/a and add 0 EPSS points to the score. They still triage on KEV status, CVSS (9.0+ treated as PoC), exposure and criticality, and the input section links to the live FIRST API for them.",
            },
            {
              label: "Privacy & Scope",
              value: "100% client-side execution with embedded snapshots; CVEs outside the embedded snapshot still triage by CVSS, exposure, asset criticality, and SLA age",
            },
          ]}
        />

        <LinkCards
          links={[
            {
              title: "CISA Known Exploited Vulnerabilities (KEV) Catalog",
              site: "cisa.gov",
              href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            },
            {
              title: "FIRST Exploit Prediction Scoring System (EPSS)",
              site: "first.org",
              href: "https://www.first.org/epss/",
            },
            {
              title: "CISA Stakeholder-Specific Vulnerability Categorization (SSVC)",
              site: "cisa.gov",
              href: "https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc",
            },
            {
              title: "ISACA CISM Exam Content Outline",
              site: "isaca.org",
              href: "https://www.isaca.org/credentialing/cism/cism-exam-content-outline",
            },
          ]}
        />
      </Section>

      <BackToTop />
    </Page>
  );
}
