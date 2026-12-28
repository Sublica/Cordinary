#[test]
fn pre_existing_public_error_enums_stay_exhaustive() {
    fn check_creds(e: &cordinary_client::CredentialsError) {
        match e {
            cordinary_client::CredentialsError::Io(_)
            | cordinary_client::CredentialsError::Invalid => {}
        }
    }
    fn check_station(e: &cordinary_client::StationError) {
        match e {
            cordinary_client::StationError::Rejected { .. }
            | cordinary_client::StationError::Transient { .. }
            | cordinary_client::StationError::Ambiguous
            | cordinary_client::StationError::Superseded
            | cordinary_client::StationError::Revoked
            | cordinary_client::StationError::DeviceMismatch
            | cordinary_client::StationError::Refused
            | cordinary_client::StationError::Protocol
            | cordinary_client::StationError::Io(_) => {}
        }
    }
    fn check_room(e: &cordinary_client::RoomError) {
        match e {
            cordinary_client::RoomError::Rejected { .. }
            | cordinary_client::RoomError::Transient { .. }
            | cordinary_client::RoomError::ForkDetected { .. }
            | cordinary_client::RoomError::MissingParents(_)
            | cordinary_client::RoomError::InvalidCommitment
            | cordinary_client::RoomError::InvalidSnapshotProof(_)
            | cordinary_client::RoomError::Crypto(_)
            | cordinary_client::RoomError::Refused
            | cordinary_client::RoomError::Protocol
            | cordinary_client::RoomError::Ambiguous
            | cordinary_client::RoomError::Io(_) => {}
        }
    }
    fn check_custody(e: &cordinary_client::CustodyRefusal) {
        match e {
            cordinary_client::CustodyRefusal::Store(_)
            | cordinary_client::CustodyRefusal::Entropy
            | cordinary_client::CustodyRefusal::InvalidPurpose => {}
        }
    }
    fn check_mint(e: &cordinary_client::MintRefusal) {
        match e {
            cordinary_client::MintRefusal::Custody(_)
            | cordinary_client::MintRefusal::Readback(_) => {}
        }
    }
    check_creds(&cordinary_client::CredentialsError::Invalid);
    check_station(&cordinary_client::StationError::Protocol);
    check_room(&cordinary_client::RoomError::Protocol);
    check_custody(&cordinary_client::CustodyRefusal::Entropy);
    check_mint(&cordinary_client::MintRefusal::Custody(
        cordinary_client::CustodyRefusal::Entropy,
    ));
}
