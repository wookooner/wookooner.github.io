---
title: "VPB"
ko: "볼륨 매개변수 블록"
kind: "struct"
aliases: ["Volume parameter block"]
summary: "저장 장치와 그 위에 탑재된 파일 시스템 볼륨의 관계를 표현한다."
defined_in: "Windows 자료형·I/O"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

저장 장치와 그 위에 탑재된 파일 시스템 볼륨의 관계를 표현한다.

## 헷갈리는 점

볼륨 위에서 열린 개별 파일을 나타내는 FILE_OBJECT와 다르다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `VPB` 표기를 확인한다.
