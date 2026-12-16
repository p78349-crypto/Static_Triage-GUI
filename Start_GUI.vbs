Option Explicit

Dim fso, shell, env, root, pythonw, command
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
Set env = shell.Environment("PROCESS")
root = fso.GetParentFolderName(WScript.ScriptFullName)

If fso.FileExists(root & "\.venv\Scripts\pythonw.exe") Then
    pythonw = root & "\.venv\Scripts\pythonw.exe"
    env("PYTHONNOUSERSITE") = "1"
Else
    pythonw = "pythonw.exe"
End If

env("PYTHONUTF8") = "1"
shell.CurrentDirectory = root
command = Chr(34) & pythonw & Chr(34) & " " & Chr(34) & root & "\triage_gui.py" & Chr(34)
shell.Run command, 0, False
WScript.Quit 0
