from aegis.v2 import auth_pb2, company_pb2


def test_workspace_proto_contract_is_available():
    assert (
        auth_pb2.RegisterRequest(
            name="Ada", email="ada@example.com", password="secret"
        ).email
        == "ada@example.com"
    )
    assert (
        auth_pb2.SwitchWorkspaceRequest(workspace_id="workspace-1").workspace_id
        == "workspace-1"
    )
    assert (
        auth_pb2.GetMeResponse(workspace_visibility="private").workspace_visibility
        == "private"
    )
    assert (
        company_pb2.CreateWorkspaceRequest(name="Lab", visibility="shared").visibility
        == "shared"
    )
    assert (
        company_pb2.ListWorkspacesResponse(
            workspaces=[company_pb2.WorkspaceSummary(id="workspace-1")]
        )
        .workspaces[0]
        .id
        == "workspace-1"
    )
    assert (
        company_pb2.AcceptWorkspaceInvitationRequest(
            invitation_token="invitation"
        ).invitation_token
        == "invitation"
    )
