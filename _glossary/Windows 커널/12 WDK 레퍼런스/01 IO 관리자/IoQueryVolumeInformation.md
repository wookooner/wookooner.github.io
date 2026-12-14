---
title: "IoQueryVolumeInformation"
ko: "볼륨 정보 조회(내부용)"
kind: function
summary: "Microsoft는 IoQueryVolumeInformation 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[ZwQueryVolumeInformationFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryvolumeinformation"
---

## 공식 설명

> Microsoft reserves the IoQueryVolumeInformation function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |
| `FsInformationClass` |  |  |  |
| `Length` |  |  |  |
| `FsInformation` |  |  |  |
| `ReturnedLength` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [IoQueryVolumeInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryvolumeinformation)
