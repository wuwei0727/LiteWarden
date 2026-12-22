Add-Type -AssemblyName System.Windows.Forms
$form = New-Object System.Windows.Forms.Form
$form.Text = "LiteWardenDesktopTest:0:0"
$name = New-Object System.Windows.Forms.TextBox
$name.AccessibleName = "Username"
$pwd = New-Object System.Windows.Forms.TextBox
$pwd.AccessibleName = "Password"
$pwd.UseSystemPasswordChar = $true
$pwd.Top = 54
$search = New-Object System.Windows.Forms.TextBox
$search.AccessibleName = "Search"
$search.Top = 110
$form.Controls.AddRange(@($name,$pwd,$search))
$search.Add_TextChanged({$form.Text = "Unexpected input"; $form.Close()})
$pwd.Add_TextChanged({$form.Text = "LiteWardenDesktopTest:$($name.Text.Length):$($pwd.Text.Length)"})
[System.Windows.Forms.Application]::Run($form)
