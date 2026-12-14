---
title: "IoCheckQuerySetVolumeInformation"
ko: "볼륨 정보 검사(내부용)"
kind: function
summary: "Microsoft는 IoCheckQuerySetVolumeInformation 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[ZwQueryVolumeInformationFile]]", "[[ZwSetVolumeInformationFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckquerysetvolumeinformation"
---

## 공식 설명

> Microsoft reserves the IoCheckQuerySetVolumeInformation function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FsInformationClass` |  |  |  |
| `Length` |  |  |  |
| `SetOperation` |  |  |  |

## 반환값

IoCheckQuerySetVolumeInformation returns STATUS_SUCCESS if the parameters are valid; otherwise, it returns one of the following error codes. | Return Code | Description | | ----------- | ----------- | | STATUS_INVALID_INFO_CLASS | The value specified in *FsInformationClass* is not a valid…

## 출처

- Microsoft Learn: [IoCheckQuerySetVolumeInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckquerysetvolumeinformation)
