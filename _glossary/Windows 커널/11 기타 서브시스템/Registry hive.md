---
title: "레지스트리 하이브"
ko: "Registry hive"
kind: concept
aliases: ["Registry hive", "Hive", "CMHIVE", "_CMHIVE", "HBASE_BLOCK", "NTUSER.DAT", "RegLoadAppKey"]
summary: "레지스트리 트리 한 덩어리를 담은 파일과 그 메모리 표현. SYSTEM, SOFTWARE, SAM, NTUSER.DAT 등."
defined_in: "ntoskrnl.exe · Configuration Manager"
related: ["[[Configuration Manager]]", "[[Services key]]", "[[CLFS]]", "[[CM_KEY_NODE]]"]
status: draft
---

## 어떻게 쓰이나

- 파일 위치: `C:\Windows\System32\config\`(SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT), 사용자별 `NTUSER.DAT`.
- 파일 형식: 기본 블록(`HBASE_BLOCK`, 서명 `regf`) → bin(`hbin`) → 셀(cell). 셀 종류: 키 노드 `CM_KEY_NODE`(`nk`), 값 `CM_KEY_VALUE`(`vk`), 보안 `sk`.
- 메모리에서는 하이브마다 `_CMHIVE`가 있다. → [[Configuration Manager]]

## 헷갈리는 점

- 하이브 파서는 커널이 복잡한 파일 형식을 해석하는 코드라, 공개 연구에서 많은 메모리 손상 버그가 보고되었다.
- 앱 하이브(`RegLoadAppKey`)는 일반 사용자도 자기 파일을 하이브로 올릴 수 있게 해 준다 → 공격 표면.
- "키(key)"는 폴더, "값(value)"은 파일에 해당한다. 값 이름 `(기본값)`은 이름 없는 값.

## 확인 방법

- WinDbg: `!reg hivelist`, `!reg findkcb <경로>`
