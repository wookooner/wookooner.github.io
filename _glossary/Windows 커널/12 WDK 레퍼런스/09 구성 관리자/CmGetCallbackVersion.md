---
title: "CmGetCallbackVersion"
ko: "레지스트리 콜백 버전 조회"
kind: function
summary: "CmGetCallbackVersion 루틴은 구성 관리자의 레지스트리 콜백 기능 현재 버전의 주 버전 번호와 부 버전 번호를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[REG_POST_CREATE_KEY_INFORMATION]]", "[[ZwCreateKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmgetcallbackversion"
---

## 공식 설명

> The CmGetCallbackVersion routine retrieves the major and minor version numbers for the current version of the configuration manager's registry callback feature.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Major` | out, optional | A pointer to a location that receives the major version number. |  |
| `Minor` | out, optional | A pointer to a location that receives the minor version number. |  |

## 출처

- Microsoft Learn: [CmGetCallbackVersion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmgetcallbackversion)
