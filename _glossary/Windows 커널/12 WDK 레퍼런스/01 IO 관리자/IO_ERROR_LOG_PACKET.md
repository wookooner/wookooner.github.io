---
title: "IO_ERROR_LOG_PACKET"
ko: "오류 로그 패킷"
kind: struct
summary: "IO_ERROR_LOG_PACKET 구조체는 오류 로그 항목의 헤더 역할을 한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet"
---

## 공식 설명

> The IO_ERROR_LOG_PACKET structure serves as the header for an error log entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_ERROR_LOG_PACKET.MajorFunctionCode|MajorFunctionCode]] — 주 함수 코드
- [[IO_ERROR_LOG_PACKET.RetryCount|RetryCount]] — 재시도 횟수
- [[IO_ERROR_LOG_PACKET.DumpDataSize|DumpDataSize]] — DumpData 크기
- [[IO_ERROR_LOG_PACKET.NumberOfStrings|NumberOfStrings]] — 삽입 문자열 수
- [[IO_ERROR_LOG_PACKET.StringOffset|StringOffset]] — 문자열 오프셋
- [[IO_ERROR_LOG_PACKET.EventCategory|EventCategory]] — 이벤트 범주
- [[IO_ERROR_LOG_PACKET.ErrorCode|ErrorCode]] — 오류 코드
- [[IO_ERROR_LOG_PACKET.UniqueErrorValue|UniqueErrorValue]] — 고유 오류 값
- [[IO_ERROR_LOG_PACKET.FinalStatus|FinalStatus]] — 최종 상태
- [[IO_ERROR_LOG_PACKET.SequenceNumber|SequenceNumber]] — 시퀀스 번호
- [[IO_ERROR_LOG_PACKET.IoControlCode|IoControlCode]] — I/O 제어 코드
- [[IO_ERROR_LOG_PACKET.DeviceOffset|DeviceOffset]] — 장치 오프셋
- [[IO_ERROR_LOG_PACKET.DumpData|DumpData]] — 덤프 데이터

## 출처

- Microsoft Learn: [IO_ERROR_LOG_PACKET](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet)
