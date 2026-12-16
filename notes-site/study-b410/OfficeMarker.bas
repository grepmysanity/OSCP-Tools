Attribute VB_Name = "TeachingMarker"
Option Explicit
' CC0-1.0. UNEXECUTED. Import into an owned workbook on an authorized Office lab.
' Invoke manually; no open-event or autorun macro, shell, network or policy change.
Public Sub RecordTeachingMarker()
    Debug.Print "TEACH-42 " & Application.Version & " workbook=" & ThisWorkbook.Name
    MsgBox "Teaching marker 42", vbInformation, "Owned lab"
End Sub
