---
title: "IO_CREATE_STREAM_FILE_OPTIONS"
ko: "스트림 파일 생성 옵션"
kind: struct
summary: "IO_CREATE_STREAM_FILE_OPTIONS 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoCreateStreamFileObjectEx2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-io_create_stream_file_options"
---

## 공식 설명

> Learn more about the IO_CREATE_STREAM_FILE_OPTIONS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 8 |

## 필드

- [[IO_CREATE_STREAM_FILE_OPTIONS.Size|Size]] — 구조체 크기
- [[IO_CREATE_STREAM_FILE_OPTIONS.Flags|Flags]] — 스트림 파일 생성 플래그
- [[IO_CREATE_STREAM_FILE_OPTIONS.TargetDeviceObject|TargetDeviceObject]] — 대상 장치 객체

## 출처

- Microsoft Learn: [IO_CREATE_STREAM_FILE_OPTIONS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-io_create_stream_file_options)
