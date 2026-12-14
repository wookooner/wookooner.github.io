---
title: "PsUnregisterAvailableCpusChangeNotification"
ko: "CPU 변경 알림 등록 해제"
kind: function
summary: "PsUnregisterAvailableCpusChangeNotification 함수는 PsRegisterProcessAvailableCpusChangeNotification 또는 PsRegisterSystemAvailableCpusChangeNotification으로 이전에 수행한 등록을 해제한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsRegisterProcessAvailableCpusChangeNotification]]", "[[PsRegisterSystemAvailableCpusChangeNotification]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psunregisteravailablecpuschangenotification"
---

## 공식 설명

> The PsUnregisterAvailableCpusChangeNotification function unregisters a registration previously performed by PsRegisterProcessAvailableCpusChangeNotification or PsRegisterSystemAvailableCpusChangeNotification.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RegistrationHandle` | in | Handle returned by a call to PsRegisterProcessAvailableCpusChangeNotification or PsRegisterSystemAvailableCpusChangeNotification. | [[PsRegisterProcessAvailableCpusChangeNotification]], [[PsRegisterSystemAvailableCpusChangeNotification]] |

## 출처

- Microsoft Learn: [PsUnregisterAvailableCpusChangeNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psunregisteravailablecpuschangenotification)
