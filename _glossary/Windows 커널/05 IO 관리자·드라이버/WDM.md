---
title: "WDM"
ko: "Windows 드라이버 모델"
kind: framework
aliases: ["Windows Driver Model"]
summary: "Windows Driver Model. IRP를 직접 다루는 전통적인 드라이버 작성 모델."
defined_in: "WDK (wdm.h)"
related: ["[[KMDF]]", "[[IRP]]", "[[MajorFunction]]", "[[WDK]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버가 [[DRIVER_OBJECT]]의 [[MajorFunction]] 표를 직접 채우고 [[IRP]]를 직접 처리·완료한다.
- PnP·전원 관리 IRP도 직접 처리해야 해서 코드가 길고 실수하기 쉽다.
- 분석 대상 서드파티 드라이버(특히 소프트웨어 드라이버)는 아직 WDM 스타일이 많다.

## 헷갈리는 점

- WDM은 "모델"이고 별도 라이브러리가 없다. [[KMDF]]는 WDM 위에 얹은 프레임워크.
- WDM 드라이버를 리버싱할 때는 `DriverEntry`에서 `MajorFunction[0xE]`(= [[IRP_MJ_DEVICE_CONTROL]])에 넣는 함수를 먼저 찾는다.
